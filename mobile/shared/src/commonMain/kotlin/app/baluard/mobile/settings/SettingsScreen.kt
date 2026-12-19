package app.baluard.mobile.settings

import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.EnterTransition
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.FastOutLinearInEasing
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.animation.togetherWith
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.AccountCircle
import androidx.compose.material.icons.filled.ChevronRight
import androidx.compose.material.icons.filled.CloudOff
import androidx.compose.material.icons.filled.CloudSync
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.Group
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Password
import androidx.compose.material.icons.filled.People
import androidx.compose.material.icons.filled.Save
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Sync
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.material3.TextButton
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.setValue
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import kotlinx.serialization.json.jsonPrimitive
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.JsonArray
import org.jetbrains.compose.resources.painterResource
import baluard_mobile.shared.generated.resources.Res
import baluard_mobile.shared.generated.resources.fellowship_lock
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.JsonObject
import app.baluard.mobile.MobileProvider
import app.baluard.mobile.MobileVault
import app.baluard.mobile.auth.AuthViewModel
import app.baluard.mobile.data.AttachmentLineStatus
import app.baluard.mobile.data.MsgBoardStatus
import app.baluard.mobile.data.MobileHealthReport
import app.baluard.mobile.data.MobileHealthFinding
import app.baluard.mobile.data.VaultRepository
import app.baluard.mobile.data.MobileSpaceSettings
import app.baluard.mobile.data.MobileSpaceStatus
import app.baluard.mobile.data.MobilePendingOp
import app.baluard.mobile.platform.OutboxFolderSupport
import app.baluard.mobile.ui.components.BaluardTextField
import app.baluard.mobile.ui.components.rememberShareOpenFlow
import app.baluard.mobile.ui.toast.Toast
import app.baluard.mobile.data.vaultTimeoutLabel
import app.baluard.mobile.detail.str
import app.baluard.mobile.i18n.t
import app.baluard.mobile.monetization.Entitlements
import app.baluard.mobile.platform.AutofillRole
import app.baluard.mobile.platform.AutofillSuggestions
import app.baluard.mobile.platform.AccessibilityFill
import app.baluard.mobile.platform.Clock
import app.baluard.mobile.platform.Biometric
import app.baluard.mobile.platform.BrowserAutofillIntegration
import app.baluard.mobile.platform.ClipboardPrefs
import app.baluard.mobile.platform.PickedFile
import app.baluard.mobile.platform.removeVaultDirectory
import app.baluard.mobile.platform.decodeImageBitmap
import app.baluard.mobile.platform.rememberImportFilePicker
import app.baluard.mobile.platform.rememberRecoverySheetSaver
import app.baluard.mobile.platform.ScreenshotPrefs
import app.baluard.mobile.platform.screenshotShieldSupported
import app.baluard.mobile.PassphraseConfig
import app.baluard.mobile.detail.formatEpochDate
import app.baluard.mobile.platform.copyToClipboard
import app.baluard.mobile.platform.setSecureFlag
import app.baluard.mobile.platform.clipboardClearLabel
import app.baluard.mobile.platform.clipboardClearPresets
import app.baluard.mobile.sync.SyncCoordinator
import app.baluard.mobile.sync.formatGitRemoteDetail
import app.baluard.mobile.sync.parseP2pRunning
import app.baluard.mobile.sync.syncOutcomeToast
import app.baluard.mobile.sync.SyncPhase
import app.baluard.mobile.sync.runSyncCycle
import app.baluard.mobile.ui.components.BaluardCard
import app.baluard.mobile.ui.components.BaluardDivider
import app.baluard.mobile.ui.components.BaluardOutlinedButton
import app.baluard.mobile.ui.components.BaluardPrimaryButton
import androidx.lifecycle.compose.LifecycleResumeEffect
import app.baluard.mobile.ui.components.BaluardTopBar
import app.baluard.mobile.ui.components.LabeledPreset
import app.baluard.mobile.ui.components.PresetDropdown
import app.baluard.mobile.ui.components.SectionCard
import app.baluard.mobile.ui.components.ToggleRow
import app.baluard.mobile.ui.components.UpgradeSheet
import app.baluard.mobile.ui.PredictiveNavHost
import app.baluard.mobile.ui.theme.BaluardTheme
import app.baluard.mobile.ui.theme.BaluardMono

/** i18n key for a pending sensitive-op kind; unknown kinds fall
 * through to the raw identifier (t() renders unknown keys verbatim). */
internal fun s4OpLabel(kind: String): String = when (kind) {
    "rotate_root_key" -> "space.opRotate"
    "member_remove" -> "space.opRemove"
    "transfer_ownership" -> "space.opTransfer"
    "member_reset" -> "space.opReset"
    "space_migrate" -> "space.opMigrate"
    "ownership_claim" -> "space.opClaim"
    "quorum_lower" -> "space.opLower"
    "kit.replace" -> "space.opKitReplace"
    "kit.disable" -> "space.opKitDisable"
    else -> kind
}

/** Localized health-finding reason: core sends a machine kind plus the
 * number it parametrizes; unknown kinds fall back to the English text. */
internal fun healthReasonText(f: MobileHealthFinding): String = when (f.kind) {
    "short" -> t("settings.healthRShort", f.n ?: 0)
    "common" -> t("settings.healthRCommon")
    "same_char" -> t("settings.healthRSameChar")
    "sequential" -> t("settings.healthRSequential")
    "old" -> t("settings.healthROld", f.n ?: 0)
    "reused" -> t("settings.healthRReused", f.n ?: 0)
    else -> f.reason
}

/**
 * Settings screen styled after Baluard design language.
 */
private sealed interface SettingsPage {
    data object Index : SettingsPage
    data class Category(val category: SettingsCategory) : SettingsPage
}

@Composable
fun SettingsScreen(
    vault: MobileVault,
    coordinator: SyncCoordinator,
    viewModel: SettingsViewModel,
    vaultTimeoutToken: String,
    onVaultTimeoutChange: (String) -> Unit,
    vaultPath: String,
    authViewModel: AuthViewModel,
    onVaultRemoved: () -> Unit = {},
    repo: VaultRepository,
    onIconsChanged: () -> Unit = {},
    onOpenPeople: () -> Unit = {},
    onSyncNudge: () -> Unit = {},
    onOpenCollections: () -> Unit = {},
    onOpenGroups: () -> Unit = {},
    onOpenSpace: () -> Unit = {},
    onOpenActivity: () -> Unit = {},
    onOpenContacts: () -> Unit = {},
    onOpenOutboxes: () -> Unit = {},
    onOpenDiagnostics: () -> Unit = {},
    onOpenGitBackup: () -> Unit = {},
    onOpenP2pSettings: () -> Unit = {},
    selectedCategory: SettingsCategory? = null,
    onSelectCategory: (SettingsCategory?) -> Unit = {},
    onBack: () -> Unit = {},
) {
    val biometric = remember { Biometric() }
    val config by viewModel.config.collectAsState()
    val status by viewModel.status.collectAsState()
    val scope = rememberCoroutineScope()

    // Sync-now feedback: shared runner choreography (spinner hold + terminal
    // beat + settle), same as the hub's sync button.
    var syncPhase by remember { mutableStateOf(SyncPhase.Idle) }
    var showSyncUpgrade by remember { mutableStateOf(false) }
    var showFellowshipSheet by remember { mutableStateOf(false) }
    val entitlement by Entitlements.state.collectAsState()
    var myRole by remember { mutableStateOf("viewer") }
    LaunchedEffect(vault) {
        myRole = repo.myRole(vault)
    }

    @Composable
    fun SettingsScaffold(category: SettingsCategory?) {
        Scaffold(
            containerColor = MaterialTheme.colorScheme.background,
            topBar = {
                BaluardTopBar(
                    title = category?.let { t(it.titleKey) } ?: t("settings.title"),
                    onBack = {
                        if (category == null) onBack() else onSelectCategory(null)
                    },
                )
            },
        ) { padding ->
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(padding)
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = 16.dp, vertical = 12.dp),
                verticalArrangement = Arrangement.spacedBy(16.dp),
            ) {
                if (category == null) {
                // Comp'd Fellowship is companion-verified, reachable only on Android; iOS has no comp path yet.
                if (Entitlements.shouldShowFellowshipStatus(entitlement)) {
                    BaluardCard(animateSize = false) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier.clickable { showFellowshipSheet = true },
                        ) {
                            Image(
                                painter = painterResource(Res.drawable.fellowship_lock),
                                contentDescription = null,
                                modifier = Modifier.size(24.dp),
                            )
                            Spacer(Modifier.width(10.dp))
                            Text(
                                text = t("fellowship.settings.title"),
                                style = MaterialTheme.typography.bodyLarge.copy(fontWeight = FontWeight.SemiBold),
                                color = MaterialTheme.colorScheme.onSurface,
                            )
                            Spacer(Modifier.weight(1f))
                            Icon(
                                imageVector = Icons.Default.ChevronRight,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                    FellowshipSheet(shown = showFellowshipSheet, onDismiss = { showFellowshipSheet = false })
                }
                SettingsCategoryIndex(
                    onSelect = onSelectCategory,
                )
            } else {
                when (category) {
                    SettingsCategory.Sync -> {
            // Sync Status Overview Card
            BaluardCard(modifier = Modifier.fillMaxWidth()) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Box(
                            modifier = Modifier
                                .size(40.dp)
                                .clip(RoundedCornerShape(10.dp))
                                .background(MaterialTheme.colorScheme.primary.copy(alpha = 0.15f)),
                            contentAlignment = Alignment.Center,
                        ) {
                            Icon(
                                imageVector = Icons.Default.CloudSync,
                                contentDescription = null,
                                tint = BaluardTheme.colors.textPrimary,
                                modifier = Modifier.size(22.dp),
                            )
                        }

                        Spacer(Modifier.width(12.dp))

                        Column {
                            Text(
                                text = t("settings.syncStatusTitle"),
                                style = MaterialTheme.typography.bodyLarge.copy(fontWeight = FontWeight.Bold),
                                color = MaterialTheme.colorScheme.onSurface,
                            )
                            Text(
                                text = t(
                                    "settings.status",
                                    status.state,
                                    if (status.active) "" else t("settings.inactiveSuffix"),
                                ),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }

                    Box(
                        modifier = Modifier
                            .clip(RoundedCornerShape(6.dp))
                            .background(
                                if (status.active) MaterialTheme.colorScheme.tertiary.copy(alpha = 0.15f)
                                else MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.3f),
                            )
                            .padding(horizontal = 8.dp, vertical = 3.dp),
                    ) {
                        Text(
                            text = if (status.active) t("settings.active") else t("settings.idle"),
                            style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.Bold),
                            color = if (status.active) MaterialTheme.colorScheme.tertiary else MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }

                Spacer(Modifier.height(12.dp))

                Text(
                    text = t("settings.pending", status.pending),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )

                Spacer(Modifier.height(12.dp))

                BaluardPrimaryButton(
                    text = when (syncPhase) {
                        SyncPhase.Synced -> t("sync.synced")
                        SyncPhase.Offline -> t("sync.offline")
                        else -> t("settings.syncNow")
                    },
                    onClick = {
                        if (syncPhase == SyncPhase.Idle) {
                            scope.launch {
                                runSyncCycle(
                                    doPull = { coordinator.syncNow(vault) },
                                    afterPull = { runCatching { viewModel.refresh(vault, coordinator) } },
                                    setPhase = { syncPhase = it },
                                    onResult = { _, tag, detail -> syncOutcomeToast(tag, detail) { t(it) } },
                                )
                            }
                        }
                    },
                    enabled = syncPhase != SyncPhase.Syncing,
                    loading = syncPhase == SyncPhase.Syncing,
                    leadingIcon = when (syncPhase) {
                        SyncPhase.Synced -> Icons.Default.Check
                        SyncPhase.Offline -> Icons.Default.CloudOff
                        else -> Icons.Default.Sync
                    },
                )
            }

            // Sync Preferences Section
            // G16: Git-backup wizard (provider + optional PAT + repo
            // name; setup_sync creates-or-reuses the repo and pushes).

            SectionCard(title = t("settings.sync")) {
                if (!entitlement.syncUnlocked) {
                    Text(
                        t("upgrade.body"),
                        style = MaterialTheme.typography.bodyMedium,
                        modifier = Modifier.padding(bottom = 8.dp),
                    )
                    BaluardOutlinedButton(
                        text = t("upgrade.subscribe"),
                        onClick = { showSyncUpgrade = true },
                        modifier = Modifier.fillMaxWidth(),
                    )
                } else {
                ToggleRow(t("settings.syncOnUnlock"), config.syncOnUnlock) {
                    viewModel.setSyncOnUnlock(it)
                }
                BaluardDivider(modifier = Modifier.padding(vertical = 12.dp))
                ToggleRow(t("settings.syncAfterChange"), config.syncAfterChange) {
                    viewModel.setSyncAfterChange(it)
                }
                BaluardDivider(modifier = Modifier.padding(vertical = 12.dp))
                ToggleRow(t("settings.syncOnForeground"), config.syncOnForeground) {
                    viewModel.setSyncOnForeground(it)
                }
                BaluardDivider(modifier = Modifier.padding(vertical = 12.dp))
                ToggleRow(
                    t("settings.backgroundSync", config.backgroundIntervalMinutes),
                    config.backgroundSyncEnabled,
                ) { viewModel.setBackgroundSync(it) }
                Text(
                    t("settings.backgroundHint"),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(start = 2.dp, bottom = 4.dp),
                )
                BaluardDivider(modifier = Modifier.padding(vertical = 12.dp))
                ToggleRow(t("settings.wifiOnly"), config.wifiOnly) {
                    viewModel.setWifiOnly(it)
                }
                }
            }
            var gitRemoteUrl by remember(vaultPath) { mutableStateOf<String?>(null) }
            var p2pRunning by remember(vaultPath) { mutableStateOf(false) }
            LaunchedEffect(vault) {
                runCatching { viewModel.refresh(vault, coordinator) }
            }
            LaunchedEffect(vault, status.active) {
                gitRemoteUrl = if (status.active) {
                    runCatching { repo.gitRemoteUrl(vault) }.getOrNull()
                } else {
                    null
                }
                p2pRunning = parseP2pRunning(runCatching { repo.p2pStatus(vault) }.getOrNull())
            }

            Text(
                text = t("sync.modeTitle"),
                style = MaterialTheme.typography.labelLarge.copy(fontWeight = FontWeight.SemiBold),
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(horizontal = 4.dp),
            )
            SyncModeCard(
                title = t("sync.modeGitLabel"),
                detail = if (status.active) {
                    formatGitRemoteDetail(gitRemoteUrl) ?: t("settings.enabled")
                } else {
                    t("sync.modeGitOff")
                },
                enabled = status.active,
                onClick = onOpenGitBackup,
            )
            SyncModeCard(
                title = t("settings.p2pTitle"),
                detail = t("settings.p2pHint"),
                enabled = p2pRunning,
                onClick = onOpenP2pSettings,
            )
            UpgradeSheet(shown = showSyncUpgrade, onDismiss = { showSyncUpgrade = false })

                    }
                    SettingsCategory.Security -> {

            // Security Section
            // G19 health states (composable scope — the dialog renders
            // outside the security card).
            var healthOpen by remember { mutableStateOf(false) }
            var healthBusy by remember { mutableStateOf(false) }
            var health by remember { mutableStateOf<MobileHealthReport?>(null) }
            var healthErr by remember { mutableStateOf<String?>(null) }

            SectionCard(title = t("settings.security")) {
                Text(
                    t("settings.autoLock"),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier.padding(bottom = 6.dp),
                )
                PresetDropdown(
                    current = vaultTimeoutToken,
                    presets = VaultRepository.vaultTimeoutPresets.map { LabeledPreset(it.token, it.labelKey) },
                    onSelect = onVaultTimeoutChange,
                )
                Text(
                    t("settings.autoLockHint"),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(top = 6.dp),
                )

                BaluardDivider(modifier = Modifier.padding(vertical = 12.dp))

                // Website icons on new entries (fetch_favicons opt-in,
                // desktop SettingsModal parity; default off for privacy).
                var fetchFavicons by remember(vaultPath) { mutableStateOf(false) }
                var faviconsLoaded by remember(vaultPath) { mutableStateOf(false) }
                LaunchedEffect(vaultPath) {
                    val json = repo.getSettings(vault) ?: return@LaunchedEffect
                    fetchFavicons = runCatching {
                        (Json.parseToJsonElement(json) as? JsonObject).str("fetch_favicons") == "true"
                    }.getOrDefault(false)
                    faviconsLoaded = true
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Text(
                        text = t("settings.favicons"),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Switch(
                        checked = fetchFavicons,
                        enabled = faviconsLoaded,
                        onCheckedChange = { want ->
                            fetchFavicons = want
                            scope.launch {
                                val ok = repo.saveSettings(
                                    vault,
                                    """{"fetch_favicons": $want}""",
                                )
                                if (!ok) fetchFavicons = !want
                            }
                        },
                        colors = SwitchDefaults.colors(
                            checkedThumbColor = MaterialTheme.colorScheme.onPrimary,
                            checkedTrackColor = MaterialTheme.colorScheme.primary,
                        ),
                    )
                }

                Text(
                    text = t("settings.faviconsHint"),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )

                if (fetchFavicons) {
                    Spacer(Modifier.height(8.dp))
                    SiteIconBackfillSection(vault = vault, repo = repo, onChanged = onIconsChanged)
                }

                BaluardDivider(modifier = Modifier.padding(vertical = 12.dp))

                // Biometric quick unlock (per-vault). Disable always works;
                // enable runs the enroll ceremony with the KEK retained from
                // a biometric quick-unlock. Without it (password-unlock
                // session), the unlock screen's post-password offer is the
                // enable path — never a second password prompt here.
                if (biometric.isAvailable()) {
                    var biometricEnrolled by remember(vaultPath) { mutableStateOf(biometric.isEnrolled(vaultPath)) }
                    var biometricBusy by remember { mutableStateOf(false) }
                    var confirmDisable by remember { mutableStateOf(false) }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = t("settings.biometric"),
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurface,
                            )
                            if (!biometricEnrolled && authViewModel.sessionKek == null) {
                                Text(
                                    text = t("settings.biometric.enableHint"),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                        Switch(
                            checked = biometricEnrolled,
                            enabled = !biometricBusy && (biometricEnrolled || authViewModel.sessionKek != null),
                            onCheckedChange = { want ->
                                when {
                                    !want -> confirmDisable = true
                                    else -> {
                                        val kek = authViewModel.sessionKek
                                        if (kek != null) {
                                            biometricBusy = true
                                            biometric.enroll(
                                                vaultKey = vaultPath,
                                                kek = kek,
                                                title = t("login.biometricTitle"),
                                                onSuccess = {
                                                    kek.fill(0)
                                                    biometricBusy = false
                                                    biometricEnrolled = true
                                                },
                                                onError = { _, _ ->
                                                    kek.fill(0)
                                                    biometricBusy = false
                                                },
                                            )
                                        }
                                    }
                                }
                            },
                            colors = SwitchDefaults.colors(
                                checkedThumbColor = MaterialTheme.colorScheme.onPrimary,
                                checkedTrackColor = MaterialTheme.colorScheme.primary,
                            ),
                        )
                    }

                    if (confirmDisable) {
                        AlertDialog(
                            onDismissRequest = { confirmDisable = false },
                            title = { Text(t("settings.biometric.disableTitle")) },
                            text = { Text(t("settings.biometric.disableBody")) },
                            confirmButton = {
                                TextButton(onClick = {
                                    confirmDisable = false
                                    biometric.disenroll(vaultPath)
                                    biometricEnrolled = false
                                }) {
                                    Text(t("settings.biometric.disableConfirm"), color = MaterialTheme.colorScheme.error)
                                }
                            },
                            dismissButton = {
                                TextButton(onClick = { confirmDisable = false }) {
                                    Text(t("common.cancel"))
                                }
                            },
                        )
                    }

                    BaluardDivider(modifier = Modifier.padding(vertical = 12.dp))
                }

                // Security key (FIDO2 hmac-secret): one operation-scoped
                // NFC/USB transport, with the same seal format as desktop.
                if (app.baluard.mobile.platform.securityKeysSupported()) {
                    var hardwareEnabled by remember(vaultPath) { mutableStateOf(false) }
                    var hardwareBusy by remember { mutableStateOf(false) }
                    var hardwareAttestation by remember { mutableStateOf<String?>(null) }
                    var confirmHardwareEnable by remember { mutableStateOf(false) }
                    // BL0130: disabling the seal downgrades the at-rest
                    // protection, so it demands a typed confirmation AND a
                    // master-password proof (desktop M4 parity).
                    var confirmHardwareDisable by remember { mutableStateOf(false) }
                    var hwDisablePw by remember { mutableStateOf("") }
                    var hwDisableError by remember { mutableStateOf(false) }
                    var hwDisableBusy by remember { mutableStateOf(false) }
                    LaunchedEffect(vaultPath) {
                        runCatching {
                            val status = Json.parseToJsonElement(vault.hardwareStatus(true)).jsonObject
                            hardwareEnabled = status.str("enabled") == "true"
                            hardwareAttestation = status.str("attestation")?.takeIf { it.isNotEmpty() && it != "null" }
                        }
                    }
                    fun runHardwareChange(want: Boolean) {
                        hardwareBusy = true
                        scope.launch {
                            try {
                                val response = app.baluard.mobile.platform.withSecurityKeyTransport { transport ->
                                    if (want) vault.hardwareEnable(transport) else vault.hardwareDisable(transport)
                                }
                                val json = Json.parseToJsonElement(response).jsonObject
                                hardwareEnabled = want
                                hardwareAttestation = json.str("attestation")
                                    ?.takeIf { it.isNotEmpty() && it != "null" }
                                Toast.success(t(if (want) "settings.hardwareKeyEnabled" else "settings.hardwareKeyDisabled"))
                            } catch (e: Exception) {
                                Toast.error(app.baluard.mobile.platform.securityKeyErrorMessage(e))
                            } finally {
                                hardwareBusy = false
                            }
                        }
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = t("settings.hardwareKey"),
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurface,
                            )
                            Text(
                                text = when {
                                    hardwareBusy -> t("settings.hardwareKeyHold")
                                    hardwareAttestation == "verified" -> t("settings.hardwareKeyVerified")
                                    hardwareAttestation == "unknown-vendor" -> t("settings.hardwareKeyUnknown")
                                    else -> t("settings.hardwareKeyHint")
                                },
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        Switch(
                            checked = hardwareEnabled,
                            enabled = !hardwareBusy,
                            onCheckedChange = { want ->
                                if (want) {
                                    confirmHardwareEnable = true
                                } else {
                                    confirmHardwareDisable = true
                                }
                            },
                            colors = SwitchDefaults.colors(
                                checkedThumbColor = MaterialTheme.colorScheme.onPrimary,
                                checkedTrackColor = MaterialTheme.colorScheme.primary,
                            ),
                        )
                    }
                    if (confirmHardwareDisable) {
                        AlertDialog(
                            onDismissRequest = {
                                confirmHardwareDisable = false
                                hwDisablePw = ""
                                hwDisableError = false
                            },
                            title = { Text(t("settings.hardwareKeyDisableTitle")) },
                            text = {
                                Column {
                                    Text(t("settings.hardwareKeyDisableBody"))
                                    Spacer(Modifier.height(12.dp))
                                    OutlinedTextField(
                                        value = hwDisablePw,
                                        onValueChange = {
                                            hwDisablePw = it
                                            hwDisableError = false
                                        },
                                        singleLine = true,
                                        visualTransformation = PasswordVisualTransformation(),
                                        isError = hwDisableError,
                                        supportingText = if (hwDisableError) {
                                            { Text(t("login.wrongPassword")) }
                                        } else null,
                                        modifier = Modifier.fillMaxWidth(),
                                    )
                                }
                            },
                            confirmButton = {
                                TextButton(enabled = !hwDisableBusy, onClick = {
                                    if (hwDisableBusy) return@TextButton
                                    hwDisableBusy = true
                                    scope.launch {
                                        val ok = try {
                                            vault.repromptVerify(hwDisablePw)
                                            true
                                        } catch (e: CancellationException) {
                                            throw e
                                        } catch (e: app.baluard.mobile.BaluardException.WrongPassword) {
                                            hwDisableError = true
                                            hwDisableBusy = false
                                            return@launch
                                        } catch (e: Exception) {
                                            // Lockout, in-flight, transport: not a
                                            // wrong guess — show it, keep the entry.
                                            Toast.error(e.message ?: e.toString())
                                            hwDisableBusy = false
                                            return@launch
                                        }
                                        hwDisableBusy = false
                                        if (ok) {
                                            confirmHardwareDisable = false
                                            hwDisablePw = ""
                                            hwDisableError = false
                                            runHardwareChange(false)
                                        } else {
                                            hwDisableError = true
                                        }
                                    }
                                }) { Text(t("common.confirm")) }
                            },
                            dismissButton = {
                                TextButton(onClick = {
                                    confirmHardwareDisable = false
                                    hwDisablePw = ""
                                    hwDisableError = false
                                }) {
                                    Text(t("common.cancel"))
                                }
                            },
                        )
                    }
                    if (confirmHardwareEnable) {
                        AlertDialog(
                            onDismissRequest = { confirmHardwareEnable = false },
                            title = { Text(t("settings.hardwareKeyEnableTitle")) },
                            text = { Text(t("settings.hardwareKeyEnableBody")) },
                            confirmButton = {
                                TextButton(onClick = {
                                    confirmHardwareEnable = false
                                    runHardwareChange(true)
                                }) {
                                    Text(t("common.confirm"))
                                }
                            },
                            dismissButton = {
                                TextButton(onClick = { confirmHardwareEnable = false }) {
                                    Text(t("common.cancel"))
                                }
                            },
                        )
                    }
                    BaluardDivider(modifier = Modifier.padding(vertical = 12.dp))
                }

                // Clipboard auto-clear (device-local, desktop parity).
                val clipboardPrefs = remember { ClipboardPrefs() }
                var clipboardSeconds by remember { mutableStateOf(clipboardPrefs.loadSeconds()) }
                Text(
                    t("settings.clipboardClear"),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier.padding(bottom = 6.dp),
                )
                PresetDropdown(
                    current = clipboardSeconds,
                    presets = clipboardClearPresets.map { LabeledPreset(it.seconds, it.labelKey) },
                    onSelect = {
                        clipboardSeconds = it
                        clipboardPrefs.saveSeconds(it)
                    },
                )
                Text(
                    t("settings.clipboardClearHint"),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(top = 6.dp),
                )

                BaluardDivider(modifier = Modifier.padding(vertical = 12.dp))

                // Allow screenshots (default off, fail secure). Only
                // offered where the shield is actually implemented — an OS
                // without one must not show a toggle that does nothing.
                if (screenshotShieldSupported()) {
                    val screenshotPrefs = remember { ScreenshotPrefs() }
                    var allowScreenshots by remember { mutableStateOf(screenshotPrefs.allowScreenshots()) }
                    ToggleRow(
                        t("settings.allowScreenshots"),
                        allowScreenshots,
                    ) { allow ->
                        allowScreenshots = allow
                        screenshotPrefs.setAllowScreenshots(allow)
                        setSecureFlag(!allow)
                    }
                    Text(
                        t("settings.allowScreenshotsHint"),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(top = 6.dp),
                    )
                }

                BaluardDivider(modifier = Modifier.padding(vertical = 12.dp))

                // G3: recovery-phrase rotation (D74 ceremony). The current
                // master password gates it; the new 24 words show once.
                var rotateOpen by remember { mutableStateOf(false) }
                var rotatePw by remember { mutableStateOf("") }
                var rotateErr by remember { mutableStateOf<String?>(null) }
                var rotateBusy by remember { mutableStateOf(false) }
                var rotatedWords by remember { mutableStateOf<List<String>?>(null) }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Text(
                        text = t("settings.rotatePhrase"),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                        modifier = Modifier.weight(1f),
                    )
                    TextButton(onClick = { rotateOpen = true; rotateErr = null }, enabled = !rotateBusy) {
                        Text(t("settings.rotatePhraseBtn"))
                    }
                }
                Text(
                    t("settings.rotatePhraseHint"),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(top = 6.dp),
                )

                if (rotateOpen && rotatedWords == null) {
                    AlertDialog(
                        onDismissRequest = { if (!rotateBusy) rotateOpen = false },
                        title = { Text(t("settings.rotatePhraseTitle")) },
                        text = {
                            Column {
                                Text(
                                    t("settings.rotatePhraseBody"),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                Spacer(Modifier.height(8.dp))
                                OutlinedTextField(
                                    value = rotatePw,
                                    onValueChange = { rotatePw = it },
                                    label = { Text(t("login.passwordPlaceholder")) },
                                    singleLine = true,
                                    visualTransformation = PasswordVisualTransformation(),
                                    isError = rotateErr != null,
                                    supportingText = { rotateErr?.let { Text(it) } },
                                )
                            }
                        },
                        confirmButton = {
                            TextButton(
                                enabled = !rotateBusy && rotatePw.isNotEmpty(),
                                onClick = {
                                    rotateBusy = true
                                    rotateErr = null
                                    scope.launch {
                                        try {
                                            val json = repo.rotateRecoveryPhrase(vault, rotatePw)
                                            val words = (Json.parseToJsonElement(json) as? JsonObject)
                                                ?.get("phrase")?.jsonPrimitive?.content
                                                ?.trim()?.split(Regex("\\s+"))
                                                .orEmpty()
                                            if (words.size == 24) {
                                                rotatedWords = words
                                                rotateOpen = false
                                                rotatePw = ""
                                            } else {
                                                rotateErr = t("settings.rotatePhraseBad")
                                            }
                                        } catch (e: kotlinx.coroutines.CancellationException) {
                                            throw e
                                        } catch (e: Exception) {
                                            rotateErr = e.message ?: t("settings.rotatePhraseBad")
                                        }
                                        rotateBusy = false
                                    }
                                },
                            ) { Text(t("common.continue")) }
                        },
                        dismissButton = {
                            TextButton(onClick = { rotateOpen = false }) { Text(t("common.cancel")) }
                        },
                    )
                }

                // Words-once display after a successful rotation.
                rotatedWords?.let { words ->
                    var copiedRotation by remember { mutableStateOf(false) }
                    AlertDialog(
                        onDismissRequest = {},
                        title = { Text(t("settings.rotatePhraseDoneTitle")) },
                        text = {
                            Column {
                                Text(
                                    t("settings.rotatePhraseDoneBody"),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                Spacer(Modifier.height(8.dp))
                                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                    words.chunked(2).forEachIndexed { rowIdx, pair ->
                                        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                                            pair.forEachIndexed { colIdx, w ->
                                                Text(
                                                    text = "${rowIdx * 2 + colIdx + 1}. $w",
                                                    style = MaterialTheme.typography.bodyMedium,
                                                    fontFamily = BaluardMono,
                                                )
                                            }
                                        }
                                    }
                                }
                            }
                        },
                        confirmButton = {
                            Row {
                                TextButton(onClick = {
                                    copyToClipboard(words.joinToString(" "))
                                    copiedRotation = true
                                }) {
                                    Text(if (copiedRotation) t("common.copied") else t("recovery.copyPhrase"))
                                }
                                TextButton(onClick = { rotatedWords = null }) {
                                    Text(t("recovery.ack"))
                                }
                            }
                        },
                    )
                }

                BaluardDivider(modifier = Modifier.padding(vertical = 12.dp))

                // G19: password health check (vault.health) — a decrypting
                // pass; findings are read-only, search the hub for the row.
                // States live at composable scope: the dialog below sits
                // outside this card's lambda.
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable {
                            if (!healthBusy) {
                                healthOpen = true
                                healthBusy = true
                                health = null
                                healthErr = null
                                scope.launch {
                                    runCatching { repo.healthReport(vault) }
                                        .onSuccess { health = it }
                                        .onFailure {
                                            healthErr = it.message
                                                ?.removePrefix("detail=")
                                                ?.ifBlank { t("error.generic") }
                                        }
                                    healthBusy = false
                                }
                            }
                        },
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = t("settings.healthTitle"),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                        modifier = Modifier.weight(1f),
                    )
                }
            }

            if (healthOpen) {
                AlertDialog(
                    onDismissRequest = { healthOpen = false },
                    title = { Text(t("settings.healthTitle")) },
                    text = {
                        Column(
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                            modifier = Modifier.verticalScroll(rememberScrollState()),
                        ) {
                            when {
                                healthBusy -> Text(t("settings.healthChecking"))
                                healthErr != null -> Text(
                                    healthErr ?: t("error.generic"),
                                    color = MaterialTheme.colorScheme.error,
                                )
                                health?.isEmpty == true -> Text(t("settings.healthClean"))
                                health != null -> {
                                    val r = health!!
                                    val sections: List<Pair<String, List<MobileHealthFinding>>> = listOf(
                                        "settings.healthWeak" to r.weak,
                                        "settings.healthReused" to r.reused,
                                        "settings.healthOld" to r.old,
                                    )
                                    sections.forEach { (label, findings) ->
                                        if (findings.isNotEmpty()) {
                                            Text(
                                                t(label),
                                                style = MaterialTheme.typography.labelLarge,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                            )
                                            findings.forEach { f ->
                                                Column {
                                                    Text(f.name, style = MaterialTheme.typography.bodyMedium)
                                                    Text(
                                                        healthReasonText(f),
                                                        style = MaterialTheme.typography.bodySmall,
                                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                                    )
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    },
                    confirmButton = {
                        TextButton(onClick = { healthOpen = false }) { Text(t("common.close")) }
                    },
                )
            }

            // G5: device fleet. Lost-phone response without a desktop.
            SectionCard(title = t("settings.fleetSection")) {
                var fleet by remember(vault) { mutableStateOf<List<JsonObject>>(emptyList()) }
                var pqFleet by remember(vault) { mutableStateOf<JsonObject?>(null) }
                var thisDevice by remember(vault) { mutableStateOf("") }
                var revokeTarget by remember { mutableStateOf<JsonObject?>(null) }
                var fleetBusy by remember { mutableStateOf(false) }
                LaunchedEffect(vault) {
                    thisDevice = vault.deviceId()
                    runCatching {
                        val json = repo.devicesList(vault)
                        val root = Json.parseToJsonElement(json) as? JsonObject
                        fleet = (root?.get("devices") as? JsonArray)
                            ?.mapNotNull { it as? JsonObject }
                            .orEmpty()
                        pqFleet = root?.get("pq_fleet") as? JsonObject
                    }
                }
                val pqAllHybrid = pqFleet?.get("all_hybrid")?.jsonPrimitive?.content == "true"
                val pqGraceExpired = pqFleet?.get("grace_expired")?.jsonPrimitive?.content == "true"
                if (pqFleet != null && !pqAllHybrid) {
                    val outdatedCount = (pqFleet?.get("classic_device_ids") as? JsonArray)?.size ?: 0
                    if (outdatedCount > 0) {
                        Text(
                            text = if (pqGraceExpired) {
                                t("settings.fleetGraceExpired", outdatedCount.toString())
                            } else {
                                t("settings.fleetGraceActive", outdatedCount.toString())
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = if (pqGraceExpired) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(bottom = 8.dp),
                        )
                    }
                }
                if (fleet.isEmpty()) {
                    Text(
                        t("settings.fleetEmpty"),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                fleet.forEach { d ->
                    val id = d.get("device_id")?.jsonPrimitive?.content.orEmpty()
                    val name = d.get("name")?.jsonPrimitive?.content.orEmpty()
                    val enrolled = d.get("enrolled_at")?.jsonPrimitive?.content?.toLongOrNull()
                    val needsUpdate = d.get("needs_pq_update")?.jsonPrimitive?.content == "true"
                    val isThis = id == thisDevice
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = if (isThis) t("settings.fleetThisDevice", name) else name,
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurface,
                            )
                            if (needsUpdate) {
                                Text(
                                    text = t("settings.fleetNeedsUpdate"),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.error,
                                )
                            }
                            enrolled?.let {
                                Text(
                                    text = t("settings.fleetEnrolled", formatEpochDate(it)),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                        if (!isThis) {
                            TextButton(onClick = { revokeTarget = d }, enabled = !fleetBusy) {
                                Text(t("settings.fleetRevoke"), color = MaterialTheme.colorScheme.error)
                            }
                        }
                    }
                    if (d != fleet.last()) BaluardDivider(modifier = Modifier.padding(vertical = 12.dp))
                }
                Text(
                    t("settings.fleetHint"),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(top = 6.dp),
                )

                revokeTarget?.let { target ->
                    val tname = target.get("name")?.jsonPrimitive?.content.orEmpty()
                    AlertDialog(
                        onDismissRequest = { if (!fleetBusy) revokeTarget = null },
                        title = { Text(t("settings.fleetRevokeTitle")) },
                        text = { Text(t("settings.fleetRevokeBody", tname)) },
                        confirmButton = {
                            TextButton(enabled = !fleetBusy, onClick = {
                                fleetBusy = true
                                scope.launch {
                                    try {
                                        // Revocation re-keys through the device key: the
                                        // chip must be reachable inside a transport scope.
                                        app.baluard.mobile.platform.withSecurityKeyTransport { transport ->
                                            repo.deviceRevoke(vault, target.get("device_id")?.jsonPrimitive?.content.orEmpty())
                                        }
                                        val json = repo.devicesList(vault)
                                        fleet = ((Json.parseToJsonElement(json) as? JsonObject)
                                            ?.get("devices") as? JsonArray)
                                            ?.mapNotNull { it as? JsonObject }
                                            .orEmpty()
                                        Toast.success(t("settings.fleetRevoked"))
                                    } catch (e: kotlinx.coroutines.CancellationException) {
                                        throw e
                                    } catch (e: Exception) {
                                        Toast.error(e.message ?: t("settings.fleetFailed"))
                                    }
                                    fleetBusy = false
                                    revokeTarget = null
                                }
                            }) { Text(t("settings.fleetRevoke"), color = MaterialTheme.colorScheme.error) }
                        },
                        dismissButton = {
                            TextButton(onClick = { revokeTarget = null }) { Text(t("common.cancel")) }
                        },
                    )
                }
            }

                    }
                    SettingsCategory.Autofill -> {

            // Autofill Section (Android only; iOS has no requestable role,
            // Phase 7). Status refreshes when the screen regains focus after
            // the user returns from the system provider picker.
            if (AutofillRole.isSupported()) {
                SectionCard(title = t("settings.autofillSection")) {
                    var roleEnabled by remember { mutableStateOf(AutofillRole.isEnabled()) }
                    LifecycleResumeEffect(Unit) {
                        roleEnabled = AutofillRole.isEnabled()
                        onPauseOrDispose { }
                    }

                    // Passkey provider (G10 §10): deep-link to the system
                    // default-credential-provider page. The service component
                    // is never toggled here — only the user can choose a
                    // provider, and disabling ours would remove Baluard from
                    // that registry invisibly.
                    if (app.baluard.mobile.platform.credentialProviderSupported) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Column(Modifier.weight(1f)) {
                                Text(t("settings.passkeyProvider"), style = MaterialTheme.typography.bodyLarge)
                                Text(
                                    t("settings.passkeyProviderHint"),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            TextButton(onClick = {
                                if (!app.baluard.mobile.platform.openCredentialProviderSettings()) {
                                    Toast.error(t("error.generic"))
                                }
                            }) { Text(t("settings.passkeyProviderOpen")) }
                        }
                    }

                    // Autofill services: mirrors the system provider state;
                    // flipping it opens the system picker.
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text(
                            text = t("settings.autofillServices"),
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurface,
                            modifier = Modifier.weight(1f),
                        )
                        Switch(
                            checked = roleEnabled,
                            onCheckedChange = { AutofillRole.requestRole() },
                        )
                    }
                    Text(
                        t("settings.autofillServicesHint"),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(top = 6.dp),
                    )

                    BaluardDivider(modifier = Modifier.padding(vertical = 12.dp))

                    // Display autofill suggestions: inline chips or popup.
                    var inlineSuggestions by remember {
                        mutableStateOf(AutofillSuggestions.inlineEnabled())
                    }
                    Column(modifier = Modifier.padding(top = 6.dp)) {
                        Text(
                            text = t("settings.autofillSuggestions"),
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurface,
                        )
                        PresetDropdown(
                            current = if (inlineSuggestions) "inline" else "popup",
                            presets = listOf(
                                LabeledPreset("inline", "settings.autofillSuggestionsInline"),
                                LabeledPreset("popup", "settings.autofillSuggestionsPopup"),
                            ),
                            onSelect = { choice ->
                                inlineSuggestions = choice == "inline"
                                AutofillSuggestions.setInlineEnabled(choice == "inline")
                            },
                            modifier = Modifier.padding(top = 6.dp),
                        )
                        Text(
                            t("settings.autofillSuggestionsHint"),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(top = 6.dp),
                        )
                    }

                    // Browser integrations: a live mirror of each browser's
                    // own third-party autofill switch; tapping opens that
                    // browser's settings. One row per installed browser.
                    val browsers = remember { BrowserAutofillIntegration.browsers() }
                    for (browser in browsers) {
                        BaluardDivider(modifier = Modifier.padding(vertical = 12.dp))
                        var browserEnabled by remember(browser.id) {
                            mutableStateOf(browser.enabled == true)
                        }
                        LifecycleResumeEffect(browser.id) {
                            browserEnabled = BrowserAutofillIntegration.browsers()
                                .firstOrNull { it.id == browser.id }?.enabled == true
                            onPauseOrDispose { }
                        }
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = t("settings.browserIntegration." + browser.id),
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onSurface,
                                )
                                Text(
                                    t("settings.browserIntegrationHint"),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    modifier = Modifier.padding(top = 4.dp),
                                )
                            }
                            Switch(
                                checked = browserEnabled,
                                onCheckedChange = { BrowserAutofillIntegration.openSettings(browser.id) },
                            )
                        }
                    }

                    // User-defined equivalent domain groups (Bitwarden
                    // equivalent-domains parity): domains in one group
                    // autofill each other. Stored in vault settings
                    // (encrypted, git-synced).
                    BaluardDivider(modifier = Modifier.padding(vertical = 12.dp))
                    var domainGroups by remember(vaultPath) {
                        mutableStateOf<List<List<String>>>(emptyList())
                    }
                    LaunchedEffect(vaultPath) {
                        domainGroups = runCatching {
                            val json = repo.getSettings(vault) ?: return@runCatching emptyList()
                            val arr = (Json.parseToJsonElement(json) as? JsonObject)
                                ?.get("custom_equivalent_domains")
                                ?.let { it as? JsonArray }
                                ?: return@runCatching emptyList()
                            arr.mapNotNull { g ->
                                (g as? JsonArray)
                                    ?.mapNotNull { (it as? JsonPrimitive)?.content }
                                    ?.filter { it.isNotBlank() }
                                    ?.takeIf { it.size >= 2 }
                            }
                        }.getOrDefault(emptyList())
                    }
                    var showAddGroup by remember { mutableStateOf(false) }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text(
                            text = t("settings.equivalentDomainsTitle"),
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurface,
                            modifier = Modifier.weight(1f),
                        )
                        TextButton(onClick = { showAddGroup = true }) {
                            Text(t("settings.equivalentDomainsAdd"))
                        }
                    }
                    if (domainGroups.isEmpty()) {
                        Text(
                            t("settings.equivalentDomainsEmpty"),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    for ((index, group) in domainGroups.withIndex()) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Text(
                                text = group.joinToString(", "),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurface,
                                modifier = Modifier.weight(1f),
                            )
                            TextButton(onClick = {
                                val next = domainGroups.toMutableList().apply { removeAt(index) }
                                domainGroups = next
                                scope.launch {
                                    repo.saveSettings(
                                        vault,
                                        buildJsonObject {
                                            put(
                                                "custom_equivalent_domains",
                                                JsonArray(next.map { g ->
                                                    JsonArray(g.map { JsonPrimitive(it) })
                                                }),
                                            )
                                        }.toString(),
                                    )
                                }
                            }) {
                                Text(t("common.delete"))
                            }
                        }
                    }
                    Text(
                        t("settings.equivalentDomainsHint"),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(top = 6.dp),
                    )
                    if (showAddGroup) {
                        var groupInput by remember { mutableStateOf("") }
                        var addError by remember { mutableStateOf(false) }
                        androidx.compose.material3.AlertDialog(
                            onDismissRequest = { showAddGroup = false },
                            title = { Text(t("settings.equivalentDomainsAdd")) },
                            text = {
                                androidx.compose.foundation.layout.Column {
                                    androidx.compose.material3.OutlinedTextField(
                                        value = groupInput,
                                        onValueChange = { groupInput = it; addError = false },
                                        singleLine = true,
                                        isError = addError,
                                        supportingText = { Text(t("settings.equivalentDomainsAddHint")) },
                                    )
                                    if (addError) {
                                        Text(
                                            text = t("settings.equivalentDomainsAddError"),
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.error,
                                        )
                                    }
                                }
                            },
                            confirmButton = {
                                TextButton(onClick = {
                                    val group: List<String> = groupInput.split(',')
                                        .map { entry ->
                                            entry.trim().lowercase()
                                                .removePrefix("https://").removePrefix("http://")
                                                .substringBefore('/').trimEnd('/')
                                        }
                                        .filter { entry -> entry.isNotBlank() && entry.contains('.') }
                                        .distinct()
                                    // Fail visibly: fewer than two valid domains is a
                                    // user-input problem, never a silent no-op.
                                    if (group.size < 2) {
                                        addError = true
                                    } else {
                                        val next: List<List<String>> = domainGroups + listOf(group)
                                        val groupJsons = next.map { g ->
                                            val entries = g.map { entry ->
                                                kotlinx.serialization.json.JsonPrimitive(entry)
                                            }
                                            kotlinx.serialization.json.JsonArray(entries)
                                        }
                                        val groupsJson =
                                            kotlinx.serialization.json.JsonArray(groupJsons)
                                        domainGroups = next
                                        scope.launch {
                                            repo.saveSettings(
                                                vault,
                                                buildJsonObject {
                                                    put("custom_equivalent_domains", groupsJson)
                                                }.toString(),
                                            )
                                        }
                                        showAddGroup = false
                                    }
                                }) { Text(t("common.save")) }
                            },
                            dismissButton = {
                                TextButton(onClick = { showAddGroup = false }) {
                                    Text(t("common.cancel"))
                                }
                            },
                        )
                    }

                    // App-to-web suggestions (path B trust-on-first-use):
                    // web-saved logins may fill inside a native app after
                    // the user trusts the (package, domain) pairing once.
                    // Default on; that per-pairing trust prompt is the
                    // consent gate, so the switch only silences the pathway.
                    BaluardDivider(modifier = Modifier.padding(vertical = 12.dp))
                    var suggestAppLogins by remember(vaultPath) { mutableStateOf(true) }
                    var trustedApps by remember(vaultPath) {
                        mutableStateOf<List<Pair<String, String>>>(emptyList())
                    }
                    var rejectedApps by remember(vaultPath) {
                        mutableStateOf<List<Pair<String, String>>>(emptyList())
                    }
                    // Re-read on every resume (review finding #2): trust and
                    // rejection decisions happen in the :autofill process,
                    // so in-memory state here goes stale across app
                    // switches. Stale writes would silently drop pairings.
                    val readAppTrust: () -> Unit = {
                        scope.launch {
                            val json = runCatching { repo.getSettings(vault) }.getOrNull()
                                ?: return@launch
                            val obj = Json.parseToJsonElement(json) as? JsonObject
                                ?: return@launch
                            suggestAppLogins =
                                (obj["suggest_app_logins"] as? JsonPrimitive)?.content != "false"
                            fun parsePairs(key: String): List<Pair<String, String>> =
                                (obj[key] as? JsonArray)?.mapNotNull { t ->
                                    val o = t as? JsonObject ?: return@mapNotNull null
                                    val p = (o["package"] as? JsonPrimitive)?.content
                                        ?: return@mapNotNull null
                                    val d = (o["domain"] as? JsonPrimitive)?.content
                                        ?: return@mapNotNull null
                                    p to d
                                } ?: emptyList()
                            trustedApps = parsePairs("trusted_app_packages")
                            rejectedApps = parsePairs("rejected_app_packages")
                        }
                    }
                    LaunchedEffect(vaultPath) { readAppTrust() }
                    LifecycleResumeEffect(vaultPath) {
                        readAppTrust()
                        onPauseOrDispose { }
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = t("settings.suggestAppLogins"),
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurface,
                            )
                            Text(
                                t("settings.suggestAppLoginsHint"),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.padding(top = 4.dp),
                            )
                        }
                        Switch(
                            checked = suggestAppLogins,
                            onCheckedChange = { on ->
                                suggestAppLogins = on
                                scope.launch {
                                    repo.saveSettings(
                                        vault,
                                        buildJsonObject {
                                            put("suggest_app_logins", JsonPrimitive(on))
                                        }.toString(),
                                    )
                                }
                            },
                        )
                    }
                    if (suggestAppLogins && trustedApps.isNotEmpty()) {
                        Text(
                            t("settings.trustedAppsTitle"),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(top = 8.dp),
                        )
                        for ((index, pair) in trustedApps.withIndex()) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween,
                            ) {
                                Text(
                                    text = "${pair.first} / ${pair.second}",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurface,
                                    modifier = Modifier.weight(1f),
                                )
                                TextButton(onClick = {
                                    val next = trustedApps.toMutableList().apply {
                                        removeAt(index)
                                    }
                                    trustedApps = next
                                    scope.launch {
                                        repo.saveSettings(
                                            vault,
                                            buildJsonObject {
                                                put(
                                                    "trusted_app_packages",
                                                    JsonArray(next.map { p ->
                                                        buildJsonObject {
                                                            put("package", JsonPrimitive(p.first))
                                                            put("domain", JsonPrimitive(p.second))
                                                        }
                                                    }),
                                                )
                                            }.toString(),
                                        )
                                    }
                                }) {
                                    Text(t("common.delete"))
                                }
                            }
                        }
                    }
                    // Rejected pairings: "Not now" in the picker blocks the
                    // suggestion permanently (per design), so the user needs
                    // a recovery path (review finding #3). Removing a pair here
                    // lets the picker suggest it again.
                    if (suggestAppLogins && rejectedApps.isNotEmpty()) {
                        Text(
                            t("settings.rejectedAppsTitle"),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(top = 8.dp),
                        )
                        for ((index, pair) in rejectedApps.withIndex()) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween,
                            ) {
                                Text(
                                    text = "${pair.first} / ${pair.second}",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    modifier = Modifier.weight(1f),
                                )
                                TextButton(onClick = {
                                    val next = rejectedApps.toMutableList().apply {
                                        removeAt(index)
                                    }
                                    rejectedApps = next
                                    scope.launch {
                                        repo.saveSettings(
                                            vault,
                                            buildJsonObject {
                                                put(
                                                    "rejected_app_packages",
                                                    JsonArray(next.map { p ->
                                                        buildJsonObject {
                                                            put("package", JsonPrimitive(p.first))
                                                            put("domain", JsonPrimitive(p.second))
                                                        }
                                                    }),
                                                )
                                            }.toString(),
                                        )
                                    }
                                }) {
                                    Text(t("common.delete"))
                                }
                            }
                        }
                    }

                    // Use accessibility (Phase 6.5): the quick-settings fill
                    // tile for apps that ignore normal autofill. Opt-in,
                    // default off, disclosed before enabling.
                    BaluardDivider(modifier = Modifier.padding(vertical = 12.dp))
                    var a11yOn by remember { mutableStateOf(AccessibilityFill.enabled()) }
                    var showA11yDisclosure by remember { mutableStateOf(false) }
                    var a11ySystemOn by remember { mutableStateOf(AccessibilityFill.serviceEnabledInSystem()) }
                    LifecycleResumeEffect("a11y-system") {
                        a11ySystemOn = AccessibilityFill.serviceEnabledInSystem()
                        onPauseOrDispose { }
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text(
                            text = t("settings.a11yTitle"),
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurface,
                            modifier = Modifier.weight(1f),
                        )
                        Switch(
                            checked = a11yOn,
                            onCheckedChange = { want ->
                                if (want) {
                                    showA11yDisclosure = true
                                } else {
                                    AccessibilityFill.setEnabled(false)
                                    a11yOn = false
                                }
                            },
                        )
                    }
                    Text(
                        t("settings.a11ySummary"),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(top = 6.dp),
                    )
                    if (a11yOn) {
                        if (!a11ySystemOn) {
                            BaluardPrimaryButton(
                                text = t("settings.a11yOpenSystem"),
                                onClick = { AccessibilityFill.openSystemA11ySettings() },
                                modifier = Modifier.padding(top = 8.dp),
                            )
                        }
                        Text(
                            t("settings.a11yTileHint"),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(top = 6.dp),
                        )
                    }

                    // Enable disclosure (out-of-card, same composable scope).
                    if (showA11yDisclosure) {
                        AlertDialog(
                            onDismissRequest = { showA11yDisclosure = false },
                            title = { Text(t("settings.a11yDisclosureTitle")) },
                            text = { Text(t("settings.a11yDisclosureBody")) },
                            confirmButton = {
                                TextButton(onClick = {
                                    AccessibilityFill.setEnabled(true)
                                    a11yOn = true
                                    AccessibilityFill.openSystemA11ySettings()
                                    showA11yDisclosure = false
                                }) { Text(t("settings.a11yDisclosureAccept")) }
                            },
                            dismissButton = {
                                TextButton(onClick = { showA11yDisclosure = false }) {
                                    Text(t("common.cancel"))
                                }
                            },
                        )
                    }
                }
            }

                    }
                    SettingsCategory.SharedVaults -> {
            if (myRole == "owner" || myRole == "admin") {
                SectionCard(title = t("people.title")) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { onOpenPeople() },
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = t("people.entrySubtitle"),
                            style = MaterialTheme.typography.bodyMedium,
                            modifier = Modifier.weight(1f),
                        )
                    }
                    Spacer(Modifier.height(12.dp))
                    BaluardPrimaryButton(
                        text = t("people.open"),
                        onClick = { onOpenPeople() },
                    )
                }
                SectionCard(title = t("collections.title")) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { onOpenCollections() },
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = t("collections.entrySubtitle"),
                            style = MaterialTheme.typography.bodyMedium,
                            modifier = Modifier.weight(1f),
                        )
                    }
                    Spacer(Modifier.height(12.dp))
                    BaluardPrimaryButton(
                        text = t("collections.open"),
                        onClick = { onOpenCollections() },
                    )
                }
                SectionCard(title = t("people.groups")) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { onOpenGroups() },
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = t("groups.entrySubtitle"),
                            style = MaterialTheme.typography.bodyMedium,
                            modifier = Modifier.weight(1f),
                        )
                    }
                    Spacer(Modifier.height(12.dp))
                    BaluardPrimaryButton(
                        text = t("groups.open"),
                        onClick = { onOpenGroups() },
                    )
                }
                SectionCard(title = t("space.title")) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { onOpenSpace() },
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = t("space.entrySubtitle"),
                            style = MaterialTheme.typography.bodyMedium,
                            modifier = Modifier.weight(1f),
                        )
                    }
                    Spacer(Modifier.height(12.dp))
                    BaluardPrimaryButton(
                        text = t("space.open"),
                        onClick = { onOpenSpace() },
                    )
                }
            }
            // Activity is per-device local data — every member gets it.
            SectionCard(title = t("activity.title")) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { onOpenActivity() },
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = t("activity.entrySubtitle"),
                        style = MaterialTheme.typography.bodyMedium,
                        modifier = Modifier.weight(1f),
                    )
                }
                Spacer(Modifier.height(12.dp))
                BaluardPrimaryButton(
                    text = t("activity.open"),
                    onClick = { onOpenActivity() },
                )
            }
                    }
                    SettingsCategory.DirectSharing -> {
            SectionCard(title = t("contacts.listTitle")) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { onOpenContacts() },
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = t("contacts.entrySubtitle"),
                        style = MaterialTheme.typography.bodyMedium,
                        modifier = Modifier.weight(1f),
                    )
                }
                Spacer(Modifier.height(12.dp))
                BaluardPrimaryButton(
                    text = t("contacts.open"),
                    onClick = { onOpenContacts() },
                )
            }
            if (OutboxFolderSupport.isSupported()) {
                SectionCard(title = t("outbox.title")) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { onOpenOutboxes() },
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = t("outbox.entrySubtitle"),
                            style = MaterialTheme.typography.bodyMedium,
                            modifier = Modifier.weight(1f),
                        )
                    }
                    Spacer(Modifier.height(12.dp))
                    BaluardPrimaryButton(
                        text = t("outbox.open"),
                        onClick = { onOpenOutboxes() },
                    )
                }
            }
                    }
                    SettingsCategory.Data -> {

            // ── Data: import / export (G2, one core parser set) ───────
            SectionCard(title = t("settings.dataSection")) {
                val importPicker = rememberImportFilePicker()
                val saver = rememberRecoverySheetSaver()
                val importFormats = listOf(
                    "baluard", "bw-json", "bw-csv", "chrome-csv", "firefox-csv",
                    "lastpass-csv", "1password-1pux", "1password-csv", "keepass-xml",
                )
                // Human labels per format id: raw enum strings never render.
                // Import and export need SEPARATE maps — "bw-csv" means
                // Bitwarden CSV on the import side but renders as
                // "Spreadsheet" on export.
                val formatLabels = mapOf(
                    "baluard" to "settings.formatBaluard",
                    "bw-json" to "settings.formatBwJson",
                    "bw-csv" to "settings.formatBwCsv",
                    "chrome-csv" to "settings.formatChromeCsv",
                    "firefox-csv" to "settings.formatFirefoxCsv",
                    "lastpass-csv" to "settings.formatLastpassCsv",
                    "1password-1pux" to "settings.format1password1pux",
                    "1password-csv" to "settings.format1passwordCsv",
                    "keepass-xml" to "settings.formatKeePassXml",
                )
                val exportLabels = mapOf(
                    "baluard" to "settings.exportBackup",
                    "bw-csv" to "settings.exportSpreadsheet",
                )
                var pendingImport by remember { mutableStateOf<PickedFile?>(null) }
                var importFormat by remember { mutableStateOf("baluard") }
                var importBusy by remember { mutableStateOf(false) }
                var exportDialog by remember { mutableStateOf(false) }
                var exportFormat by remember { mutableStateOf("baluard") }
                var exportBusy by remember { mutableStateOf(false) }

                // Encrypted backup (docs/adr/0099-encrypted-backup.md §7): one
                // passphrase dialog serving both directions. Generated
                // 6-word default; the master password is never offered.
                val bakMagic = byteArrayOf(0x42, 0x4C, 0x44, 0x42, 0x41, 0x4B) // "BLDBAK"
                var backupMode by remember { mutableStateOf<String?>(null) }
                var backupPw by remember { mutableStateOf("") }
                var backupPwConfirm by remember { mutableStateOf("") }
                var backupPwSaved by remember { mutableStateOf(false) }
                var backupBusy by remember { mutableStateOf(false) }
                var encFile by remember { mutableStateOf<PickedFile?>(null) }

                // Master-password gate before ENCRYPTED EXPORT (§7: same
                // credential, not a new one; import stays ungated). Reuses
                // the detail-screen reprompt strings.
                var showReprompt by remember { mutableStateOf(false) }
                var repromptPw by remember { mutableStateOf("") }
                var repromptError by remember { mutableStateOf(false) }

                // G4: open a shared file someone sent (Settings entry;
                // the onboarding screen carries the pre-vault guest flow).
                val shareOpen = rememberShareOpenFlow(guestOnly = false, vault = vault, repo = repo)
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable(enabled = !shareOpen.busy) { shareOpen.open() },
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = t("share.openRow"),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                        modifier = Modifier.weight(1f),
                    )
                }
                Text(
                    text = t("share.openDesc"),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(top = 2.dp),
                )

                Spacer(Modifier.height(12.dp))

                // Import row (restored: the 3180802 share-open refactor
                // dropped it along with the export row, leaving the
                // dialogs orphaned and mobile unable to import at all).
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable(enabled = !importBusy && !exportBusy) {
                            importPicker(listOf("*/*")) { file ->
                                if (file != null) {
                                    val isEncBackup =
                                        file.bytes.size >= 6 && bakMagic.indices.all { file.bytes[it] == bakMagic[it] }
                                    when {
                                        // Encrypted container: the passphrase
                                        // dialog decides everything else.
                                        isEncBackup -> {
                                            encFile = file
                                            backupMode = "import"
                                        }
                                        // Auto-detect our own backup first: the
                                        // header identifies it with no collision
                                        // risk, so restoring a Baluard backup
                                        // never needs a format answer.
                                        file.bytes
                                            .decodeToString(0, minOf(file.bytes.size, 512))
                                            .contains("baluard.vault") -> {
                                            importFormat = "baluard"
                                            pendingImport = file
                                        }
                                        file.name.endsWith(".1pux", ignoreCase = true) -> {
                                            importFormat = "1password-1pux"
                                            pendingImport = file
                                        }
                                        file.name.endsWith(".json", ignoreCase = true) -> {
                                            importFormat = "bw-json"
                                            pendingImport = file
                                        }
                                        file.name.endsWith(".xml", ignoreCase = true) -> {
                                            importFormat = "keepass-xml"
                                            pendingImport = file
                                        }
                                        else -> {
                                            importFormat = "bw-csv"
                                            pendingImport = file
                                        }
                                    }
                                }
                            }
                        },
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = if (importBusy) t("settings.importBusy") else t("settings.importTitle"),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                        modifier = Modifier.weight(1f),
                    )
                }
                Text(
                    text = t("settings.importDesc"),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(top = 2.dp),
                )

                Spacer(Modifier.height(12.dp))

                // Export row: opens the format dialog (Baluard backup or
                // spreadsheet). The dialog carries the plaintext warning;
                // the viewer role is refused at the repo layer.
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable(enabled = !importBusy && !exportBusy) { exportDialog = true },
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = if (exportBusy) t("settings.exportBusy") else t("settings.exportTitle"),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                        modifier = Modifier.weight(1f),
                    )
                }
                Text(
                    text = t("settings.exportDesc"),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(top = 2.dp),
                )

                Spacer(Modifier.height(12.dp))

                // Import: format confirmation once a file is picked (the
                // picker's extension guesses, the user confirms).
                pendingImport?.let { file ->
                    AlertDialog(
                        onDismissRequest = { pendingImport = null },
                        title = { Text(t("settings.importPickFormat")) },
                        text = {
                            Column(
                                modifier = Modifier.verticalScroll(rememberScrollState()),
                            ) {
                                Text(
                                    file.name,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                Spacer(Modifier.height(8.dp))
                                importFormats.forEach { fmt ->
                                    Row(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .clickable { importFormat = fmt }
                                            .padding(vertical = 4.dp),
                                        verticalAlignment = Alignment.CenterVertically,
                                    ) {
                                        RadioButton(
                                            selected = importFormat == fmt,
                                            onClick = null,
                                        )
                                        Text(
                                            t(formatLabels[fmt] ?: fmt),
                                            style = MaterialTheme.typography.bodyMedium,
                                        )
                                    }
                                }
                            }
                        },
                        confirmButton = {
                            TextButton(
                                enabled = !importBusy,
                                onClick = {
                                    scope.launch {
                                        importBusy = true
                                        // UniFFI async polls the Rust future on the calling thread;
                                        // a large import is seconds of native work, so keep it off
                                        // the main dispatcher or Android ANRs mid-import.
                                        val raw = runCatching {
                                            withContext(Dispatchers.Default) {
                                                repo.importData(vault, importFormat, file.bytes)
                                            }
                                        }.getOrNull()
                                        importBusy = false
                                        pendingImport = null
                                        if (raw == null) {
                                            Toast.error(t("settings.importFailed"))
                                        } else {
                                            val s = runCatching {
                                                Json.parseToJsonElement(raw) as JsonObject
                                            }.getOrNull()
                                            val imported = (s?.get("imported") as? JsonPrimitive)?.content ?: "?"
                                            val skipped = (s?.get("skipped") as? JsonPrimitive)?.content ?: "?"
                                            Toast.success(t("settings.importDone", imported, skipped))
                                        }
                                    }
                                },
                            ) { Text(t("common.continue")) }
                        },
                        dismissButton = {
                            TextButton(onClick = { pendingImport = null }) { Text(t("common.cancel")) }
                        },
                    )
                }

                // Export: format choice + the plaintext warning. The bytes
                // ride the same SAF saver as the recovery sheet.
                if (exportDialog) {
                    AlertDialog(
                        onDismissRequest = { exportDialog = false },
                        title = { Text(t("settings.exportPickFormat")) },
                        text = {
                            Column {
                                Text(
                                    t("settings.exportWarn"),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.error,
                                )
                                Spacer(Modifier.height(8.dp))
                                listOf("baluard", "bw-csv").forEach { fmt ->
                                    Row(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .clickable { exportFormat = fmt }
                                            .padding(vertical = 4.dp),
                                        verticalAlignment = Alignment.CenterVertically,
                                    ) {
                                        RadioButton(
                                            selected = exportFormat == fmt,
                                            onClick = null,
                                        )
                                        Text(
                                            t(exportLabels[fmt] ?: fmt),
                                            style = MaterialTheme.typography.bodyMedium,
                                        )
                                    }
                                }
                                // Desktop parity: the encrypted .bldbak export
                                // rides the master-password reprompt, then the
                                // backup passphrase dialog.
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clickable {
                                            exportDialog = false
                                            showReprompt = true
                                        }
                                        .padding(vertical = 4.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Text(
                                        t("settings.backupExport"),
                                        style = MaterialTheme.typography.bodyMedium,
                                    )
                                }
                            }
                        },
                        confirmButton = {
                            TextButton(
                                enabled = !exportBusy,
                                onClick = {
                                    scope.launch {
                                        exportBusy = true
                                        val content = runCatching {
                                            repo.exportData(vault, exportFormat)
                                        }.getOrNull()
                                        exportBusy = false
                                        exportDialog = false
                                        if (content == null) {
                                            Toast.error(t("settings.exportFailed"))
                                        } else {
                                            val csv = exportFormat == "bw-csv"
                                            saver(
                                                content.encodeToByteArray(),
                                                if (csv) "text/csv" else "application/json",
                                                if (csv) "baluard-logins.csv" else "baluard-backup.json",
                                            ) { ok ->
                                                if (ok) Toast.success(t("settings.exportDone"))
                                            }
                                        }
                                    }
                                },
                            ) { Text(t("common.continue")) }
                        },
                        dismissButton = {
                            TextButton(onClick = { exportDialog = false }) { Text(t("common.cancel")) }
                        },
                    )
                }

                // Encrypted-backup passphrase dialog (§7). Export prefills a
                // generated 6-word passphrase and requires the saved
                // acknowledgment; import explains this is the backup's
                // password, not the master password.
                LaunchedEffect(backupMode) {
                    // Reset stale state on every open: a cancelled export
                    // must not leave a checked ack or half-typed confirm
                    // behind, and import must not inherit an export's
                    // generated passphrase.
                    backupPwConfirm = ""
                    backupPwSaved = false
                    if (backupMode == "export") {
                        repo?.generatePassphrase(
                            PassphraseConfig(
                                wordCount = 6u,
                                separator = "-",
                                upper = false,
                                number = false,
                                symbol = false,
                            ),
                        )?.getOrNull()?.let { backupPw = it }
                    } else if (backupMode == "import") {
                        backupPw = ""
                    }
                }
                if (backupMode != null) {
                    AlertDialog(
                        onDismissRequest = { if (!backupBusy) backupMode = null },
                        title = {
                            Text(
                                t(
                                    if (backupMode == "export") "settings.backupPassTitleExport"
                                    else "settings.backupPassTitleImport",
                                ),
                            )
                        },
                        text = {
                            Column {
                                Text(
                                    t(
                                        if (backupMode == "export") "settings.backupPassDesc"
                                        else "settings.backupPassImportDesc",
                                    ),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                Spacer(Modifier.height(8.dp))
                                OutlinedTextField(
                                    value = backupPw,
                                    onValueChange = { backupPw = it },
                                    singleLine = true,
                                    // Export shows the generated passphrase
                                    // for verification; import masks what
                                    // the user types.
                                    visualTransformation = if (backupMode == "export") {
                                        VisualTransformation.None
                                    } else {
                                        PasswordVisualTransformation()
                                    },
                                    textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = BaluardMono),
                                    modifier = Modifier.fillMaxWidth(),
                                )
                                if (backupMode == "export") {
                                    Spacer(Modifier.height(6.dp))
                                    Row {
                                        TextButton(onClick = { copyToClipboard(backupPw) }) {
                                            Text(t("common.copy"))
                                        }
                                        TextButton(onClick = {
                                            scope.launch {
                                                repo?.generatePassphrase(
                                                    PassphraseConfig(
                                                        wordCount = 6u,
                                                        separator = "-",
                                                        upper = false,
                                                        number = false,
                                                        symbol = false,
                                                    ),
                                                )?.getOrNull()?.let { backupPw = it }
                                            }
                                        }) { Text(t("settings.backupRegenerate")) }
                                    }
                                    Spacer(Modifier.height(6.dp))
                                    OutlinedTextField(
                                        value = backupPwConfirm,
                                        onValueChange = { backupPwConfirm = it },
                                        singleLine = true,
                                        label = { Text(t("settings.backupPassConfirmLabel")) },
                                        textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = BaluardMono),
                                        modifier = Modifier.fillMaxWidth(),
                                    )
                                    Spacer(Modifier.height(6.dp))
                                    Row(
                                        modifier = Modifier.clickable { backupPwSaved = !backupPwSaved },
                                        verticalAlignment = Alignment.CenterVertically,
                                    ) {
                                        RadioButton(selected = backupPwSaved, onClick = null)
                                        Text(
                                            t("settings.backupSavedAck"),
                                            style = MaterialTheme.typography.bodySmall,
                                        )
                                    }
                                }
                            }
                        },
                        confirmButton = {
                            TextButton(
                                enabled = !backupBusy && backupPw.length >= 8 &&
                                    (backupMode != "export" || (backupPw == backupPwConfirm && backupPwSaved)),
                                onClick = {
                                    scope.launch {
                                        backupBusy = true
                                        if (backupMode == "export") {
                                            // CancellationException must
                                            // keep propagating: runCatching
                                            // would swallow coroutine cancel.
                                            val r = try {
                                                vault.exportEncryptedBackup(backupPw)
                                            } catch (e: CancellationException) {
                                                throw e
                                            } catch (_: Exception) {
                                                null
                                            }
                                            if (r == null) {
                                                backupBusy = false
                                                Toast.error(t("settings.backupFailed"))
                                            } else {
                                                val entries = r.entries.toString()
                                                backupMode = null
                                                saver(
                                                    r.container,
                                                    "application/octet-stream",
                                                    "baluard-backup-${formatEpochDate(app.baluard.mobile.platform.Clock.currentTimeMillis() / 1000)}.bldbak",
                                                ) { ok ->
                                                    if (ok) Toast.success(t("settings.backupChecked", entries))
                                                }
                                                backupBusy = false
                                            }
                                        } else {
                                            val f = encFile
                                            val raw = f?.let {
                                                try {
                                                    vault.importEncryptedBackup(backupPw, it.bytes)
                                                } catch (e: CancellationException) {
                                                    throw e
                                                } catch (_: Exception) {
                                                    null
                                                }
                                            }
                                            backupBusy = false
                                            backupMode = null
                                            encFile = null
                                            if (raw == null) {
                                                Toast.error(t("settings.importFailed"))
                                            } else {
                                                val s = runCatching {
                                                    Json.parseToJsonElement(raw) as JsonObject
                                                }.getOrNull()
                                                val imported = (s?.get("imported") as? JsonPrimitive)?.content ?: "?"
                                                val skipped = (s?.get("skipped") as? JsonPrimitive)?.content ?: "?"
                                                Toast.success(t("settings.importDone", imported, skipped))
                                            }
                                        }
                                    }
                                },
                            ) {
                                Text(t(if (backupMode == "export") "settings.exportBackup" else "settings.import"))
                            }
                        },
                        dismissButton = {
                            TextButton(enabled = !backupBusy, onClick = { backupMode = null }) {
                                Text(t("common.cancel"))
                            }
                        },
                    )
                }

                if (showReprompt) {
                    AlertDialog(
                        onDismissRequest = {
                            showReprompt = false
                            repromptPw = ""
                            repromptError = false
                        },
                        title = { Text(t("detail.repromptTitle")) },
                        text = {
                            OutlinedTextField(
                                value = repromptPw,
                                onValueChange = {
                                    repromptPw = it
                                    repromptError = false
                                },
                                singleLine = true,
                                visualTransformation = PasswordVisualTransformation(),
                                isError = repromptError,
                                supportingText = if (repromptError) {
                                    { Text(t("login.wrongPassword")) }
                                } else null,
                                modifier = Modifier.fillMaxWidth(),
                            )
                        },
                        confirmButton = {
                            TextButton(onClick = {
                                scope.launch {
                                    val ok = try {
                                        vault.repromptVerify(repromptPw)
                                        true
                                    } catch (e: CancellationException) {
                                        throw e
                                    } catch (_: Exception) {
                                        false
                                    }
                                    if (ok) {
                                        showReprompt = false
                                        repromptPw = ""
                                        repromptError = false
                                        backupMode = "export"
                                    } else {
                                        repromptError = true
                                    }
                                }
                            }) { Text(t("common.continue")) }
                        },
                        dismissButton = {
                            TextButton(onClick = {
                                showReprompt = false
                                repromptPw = ""
                                repromptError = false
                            }) { Text(t("common.cancel")) }
                        },
                    )
                }
            }

            // ── Advisory message board: cleanup notices only ───────────
            var msgNotice by remember { mutableStateOf<MsgBoardStatus?>(null) }
            var msgAckBusy by remember { mutableStateOf(false) }
            LaunchedEffect(vault) {
                // Advisory only: a failed status read shows nothing.
                try {
                    msgNotice = repo.msgBoardStatus(vault)
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Exception) {
                }
            }
            val m = msgNotice
            if (m != null && (m.rewritten || m.foreign)) {
                SectionCard(title = t("settings.msgTitle")) {
                    val msg = when {
                        m.foreign -> t("settings.msgForeign")
                        m.compactionDevice != null ->
                            t(
                                "settings.msgCleanedDetails",
                                m.compactionDevice.take(8),
                                m.compactionEntries ?: 0L,
                            )
                        m.rewriteSigned == true -> t("settings.msgCleanedVerified")
                        else -> t("settings.msgCleaned")
                    }
                    Text(
                        msg,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    if (!m.foreign && m.tip != null) {
                        BaluardOutlinedButton(
                            text = if (msgAckBusy) t("common.pleaseWait") else t("settings.msgAck"),
                            enabled = !msgAckBusy,
                            onClick = {
                                scope.launch {
                                    msgAckBusy = true
                                    try {
                                        repo.msgBoardAck(vault, m.tip)
                                        msgNotice = null
                                    } catch (e: CancellationException) {
                                        throw e
                                    } catch (e: Exception) {
                                        val em = e.message.orEmpty()
                                        when {
                                            em.contains("changed again") ->
                                                Toast.error(t("settings.msgChanged"))
                                            else -> Toast.error(em)
                                        }
                                    } finally {
                                        msgAckBusy = false
                                    }
                                }
                            },
                        )
                    }
                }
            }

            // ── Attachments: reclaim the off-main blob line ────────────
            SectionCard(title = t("settings.storageTitle")) {
                var compactBusy by remember { mutableStateOf(false) }
                var compactResult by remember { mutableStateOf<String?>(null) }
                var notice by remember { mutableStateOf<AttachmentLineStatus?>(null) }
                var showStorageDetails by remember { mutableStateOf(false) }
                LaunchedEffect(vault) {
                    // Advisory only: a failed status read shows nothing.
                    try {
                        notice = repo.attachStatus(vault)
                    } catch (e: CancellationException) {
                        throw e
                    } catch (_: Exception) {
                    }
                }
                val n = notice
                if (n != null && n.foreign) {
                    val msg = t("settings.attachForeign")
                    Text(
                        msg,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Spacer(Modifier.height(8.dp))
                }
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { showStorageDetails = !showStorageDetails }
                        .padding(vertical = 4.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Text(
                        t("settings.attachTitle"),
                        style = MaterialTheme.typography.bodyMedium.copy(fontWeight = FontWeight.SemiBold),
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Icon(
                        imageVector = if (showStorageDetails) Icons.Default.ExpandLess else Icons.Default.ExpandMore,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                AnimatedVisibility(visible = showStorageDetails || (n != null && n.foreign) || compactResult != null) {
                    Column(modifier = Modifier.fillMaxWidth().padding(top = 8.dp)) {
                        Text(
                            t("settings.attachDesc"),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        Spacer(Modifier.height(12.dp))
                        BaluardPrimaryButton(
                            text = if (compactBusy) t("common.pleaseWait") else t("settings.attachCompact"),
                            enabled = !compactBusy,
                            loading = compactBusy,
                            onClick = {
                                scope.launch {
                                    compactBusy = true
                                    try {
                                        val r = repo.attachCompact(vault)
                                        val kb = r.reclaimedBytes / 1024.0
                                        // One decimal without String.format (JVM-only).
                                        val size = if (kb >= 1024) "${(kb / 1024 * 10).toInt() / 10.0} MB" else "${(kb * 10).toInt() / 10.0} KB"
                                        compactResult = t(
                                            "settings.attachResult",
                                            r.reclaimed, size, r.kept,
                                        )
                                    } catch (e: CancellationException) {
                                        throw e
                                    } catch (e: Exception) {
                                        val msg = e.message.orEmpty()
                                        compactResult = null
                                        when {
                                            msg.contains("not finished syncing") ->
                                                Toast.error(t("settings.attachPending"))
                                            msg.contains("needs every entry readable") ->
                                                Toast.error(t("settings.attachReadable"))
                                            msg.contains("older app version") ->
                                                Toast.error(t("settings.attachLegacy"))
                                            else ->
                                                Toast.error(msg.ifEmpty { t("settings.attachFailed") })
                                        }
                                    } finally {
                                        compactBusy = false
                                    }
                                }
                            },
                        )
                        compactResult?.let {
                            Spacer(Modifier.height(8.dp))
                            Text(
                                it,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                }
            }
                    }
                    SettingsCategory.Vault -> {

            SectionCard(title = t("settings.vaultSection")) {
                var confirmRemove by remember { mutableStateOf(false) }
                var removeError by remember { mutableStateOf<String?>(null) }

                // G21: vault avatar — encrypted at rest by the core;
                // the file picker bytes ride base64 into vault.avatar.set.
                var avatarB64 by remember { mutableStateOf("") }
                var avatarBusy by remember { mutableStateOf(false) }
                var avatarErr by remember { mutableStateOf<String?>(null) }
                LaunchedEffect(vault) {
                    avatarB64 = runCatching { repo?.avatarGet(vault) }.getOrNull() ?: ""
                }
                val avatarPicker = rememberImportFilePicker()
                Row(
                    modifier = Modifier.fillMaxWidth().padding(bottom = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    val decoded = remember(avatarB64) {
                        runCatching {
                            if (avatarB64.isEmpty()) null
                            else decodeImageBitmap(
                                kotlin.io.encoding.Base64.decode(avatarB64),
                            )
                        }.getOrNull()
                    }
                    if (decoded != null) {
                        Image(
                            bitmap = decoded,
                            contentDescription = t("settings.avatarTap"),
                            modifier = Modifier
                                .size(48.dp)
                                .clickable(enabled = !avatarBusy && repo != null) {
                                    avatarPicker(listOf("image/*")) { picked ->
                                        if (picked != null) pickAvatar(
                                            scope,
                                            picked,
                                            vault,
                                            repo,
                                            onDone = { b64 ->
                                                avatarErr = null
                                                avatarB64 = b64
                                            },
                                            onErr = {
                                                avatarErr = when (it) {
                                                    "bad-type" -> t("settings.avatarBadType")
                                                    "too-large" -> t("settings.avatarTooLarge")
                                                    else -> it.ifBlank { t("error.generic") }
                                                }
                                            },
                                            setBusy = { avatarBusy = it },
                                        )
                                    }
                                },
                        )
                    } else {
                        Box(
                            modifier = Modifier
                                .size(48.dp)
                                .clip(CircleShape)
                                .background(MaterialTheme.colorScheme.surfaceVariant)
                                .clickable(enabled = !avatarBusy && repo != null) {
                                    avatarPicker(listOf("image/*")) { picked ->
                                        if (picked != null) pickAvatar(
                                            scope,
                                            picked,
                                            vault,
                                            repo,
                                            onDone = { b64 ->
                                                avatarErr = null
                                                avatarB64 = b64
                                            },
                                            onErr = {
                                                avatarErr = when (it) {
                                                    "bad-type" -> t("settings.avatarBadType")
                                                    "too-large" -> t("settings.avatarTooLarge")
                                                    else -> it.ifBlank { t("error.generic") }
                                                }
                                            },
                                            setBusy = { avatarBusy = it },
                                        )
                                    }
                                },
                        )
                    }
                    Column {
                        // Level 2 contact check: every member carries a
                        // verification code; guardians compare it out-of-band
                        // before granting admin rank.
                        var myContactCode by remember { mutableStateOf<String?>(null) }
                        LaunchedEffect(vault) {
                            runCatching {
                                val o = repo?.myContactCard(vault) ?: return@runCatching
                                val obj = kotlinx.serialization.json.Json.parseToJsonElement(o)
                                    as? kotlinx.serialization.json.JsonObject
                                myContactCode = (obj?.get("verification_code") as? kotlinx.serialization.json.JsonPrimitive)?.content
                                if (app.baluard.mobile.platform.e2eBuild) {
                                    (obj?.get("card") as? kotlinx.serialization.json.JsonPrimitive)?.content?.let {
                                        app.baluard.mobile.platform.platformLogE("ContactCard", "card=$it")
                                    }
                                }
                            }
                        }
                        myContactCode?.let { code ->
                            Text(
                                text = t("people.myCode") + " " + code,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        Text(
                            text = if (avatarB64.isEmpty()) t("settings.avatarTap") else t("settings.avatarChange"),
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurface,
                        )
                        if (avatarB64.isNotEmpty()) {
                            Text(
                                text = t("settings.avatarRemove"),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.error,
                                modifier = Modifier.clickable(enabled = !avatarBusy && repo != null) {
                                    avatarBusy = true
                                    scope.launch {
                                        runCatching { repo?.avatarSet(vault, "", "png") }
                                            .onSuccess { avatarB64 = "" }
                                            .onFailure { avatarErr = it.message }
                                        avatarBusy = false
                                    }
                                },
                            )
                        }
                        avatarErr?.let {
                            Text(
                                text = it,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.error,
                            )
                        }
                    }
                }

                Text(
                    t("settings.removeVaultHint"),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(bottom = 6.dp),
                )
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable(enabled = repo != null) { confirmRemove = true },
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = t("settings.removeVault"),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.error,
                        modifier = Modifier.weight(1f),
                    )
                }
                removeError?.let {
                    Text(
                        text = it,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                        modifier = Modifier.padding(top = 6.dp),
                    )
                }

                if (confirmRemove && repo != null) {
                    AlertDialog(
                        onDismissRequest = { confirmRemove = false },
                        title = { Text(t("settings.removeVaultTitle")) },
                        text = { Text(t("settings.removeVaultBody")) },
                        confirmButton = {
                            TextButton(onClick = {
                                confirmRemove = false
                                scope.launch {
                                    // Guard: only remove a fully synced vault
                                    // (idle + zero pending). Offline or dirty
                                    // means the remote may not have everything.
                                    val st = runCatching { repo.syncStatus(vault) }.getOrNull()
                                    if (st == null || st.pending > 0u || st.state != "idle") {
                                        removeError = t("settings.removeVaultPending")
                                        return@launch
                                    }
                                    authViewModel.lock()
                                    biometric.disenroll(vaultPath)
                                    if (removeVaultDirectory(vaultPath)) {
                                        onVaultRemoved()
                                    } else {
                                        removeError = t("settings.removeVaultFailed")
                                    }
                                }
                            }) {
                                Text(t("settings.removeVaultConfirm"), color = MaterialTheme.colorScheme.error)
                            }
                        },
                        dismissButton = {
                            TextButton(onClick = { confirmRemove = false }) {
                                Text(t("common.cancel"))
                            }
                        },
                    )
                }
            }

                    }
                    SettingsCategory.About -> {

            // About & Architecture Section
            SectionCard(title = t("settings.aboutTitle")) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Box(
                        modifier = Modifier
                            .size(36.dp)
                            .clip(RoundedCornerShape(8.dp))
                            .background(MaterialTheme.colorScheme.surface),
                        contentAlignment = Alignment.Center,
                    ) {
                        Icon(
                            imageVector = Icons.Default.Shield,
                            contentDescription = null,
                            tint = BaluardTheme.colors.textPrimary,
                            modifier = Modifier.size(20.dp),
                        )
                    }
                    Spacer(Modifier.width(12.dp))
                    Column {
                        Text(
                            text = t("settings.version"),
                            style = MaterialTheme.typography.bodyMedium.copy(fontWeight = FontWeight.Bold),
                            color = MaterialTheme.colorScheme.onSurface,
                        )
                        Text(
                            text = t("settings.aboutSubtitle"),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }

            // Advanced: tools that answer support questions. Diagnostics
            // opens its own full screen — a dense table needs the width.
            SectionCard(title = t("settings.advanced")) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { onOpenDiagnostics() },
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = t("diag.title"),
                            style = MaterialTheme.typography.bodyMedium.copy(fontWeight = FontWeight.Bold),
                            color = MaterialTheme.colorScheme.onSurface,
                        )
                        Text(
                            text = t("diag.entryHint"),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    Icon(
                        imageVector = Icons.Default.ChevronRight,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }

                    }
                }
            }

            Spacer(Modifier.height(24.dp))
        }
    }
    }

    val page: SettingsPage = selectedCategory?.let { SettingsPage.Category(it) } ?: SettingsPage.Index
    PredictiveNavHost(
        targetState = page,
        depth = { if (it is SettingsPage.Index) 0 else 1 },
        backDestination = { if (it is SettingsPage.Category) SettingsPage.Index else null },
        onBack = { onSelectCategory(null) },
        label = "SettingsCategoryTransition",
    ) { current ->
        SettingsScaffold((current as? SettingsPage.Category)?.category)
    }
}

@Composable
private fun SiteIconBackfillSection(vault: MobileVault, repo: VaultRepository, onChanged: () -> Unit) {
    var status by remember { mutableStateOf<JsonObject?>(null) }
    var busy by remember { mutableStateOf(false) }
    var result by remember { mutableStateOf<String?>(null) }
    val scope = rememberCoroutineScope()

    fun snapshot(raw: String?): JsonObject? =
        raw?.let { runCatching { Json.parseToJsonElement(it) as? JsonObject }.getOrNull() }

    fun summarize(s: JsonObject): String? {
        val err = s.str("error")
        if (err == "Cancelled.") return null
        if (!err.isNullOrBlank()) return err
        val total = s.str("total")?.toIntOrNull() ?: 0
        if (total == 0) return t("settings.iconsUpToDate")
        return t(
            "settings.iconsDone",
            s.str("fetched")?.toIntOrNull() ?: 0,
            s.str("skipped")?.toIntOrNull() ?: 0,
        )
    }

    LaunchedEffect(vault) {
        val first = snapshot(runCatching { repo.faviconBackfillStatus(vault) }.getOrNull()) ?: return@LaunchedEffect
        if (first.str("running") != "true") return@LaunchedEffect
        busy = true
        status = first
        while (true) {
            delay(500)
            val now = snapshot(runCatching { repo.faviconBackfillStatus(vault) }.getOrNull()) ?: continue
            status = now
            if (now.str("running") != "true") {
                busy = false
                onChanged()
                break
            }
        }
    }

    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text(
            text = t("settings.iconsTitle"),
            style = MaterialTheme.typography.labelLarge,
            color = MaterialTheme.colorScheme.onSurface,
        )
        Text(
            text = t("settings.iconsDesc"),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )

        status?.takeIf { it.str("running") == "true" }?.let { s ->
            Text(
                text = buildString {
                    append(
                        t(
                            "settings.iconsProgress",
                            s.str("done")?.toIntOrNull() ?: 0,
                            s.str("total")?.toIntOrNull() ?: 0,
                            s.str("fetched")?.toIntOrNull() ?: 0,
                        ),
                    )
                    s.str("current_domain")?.takeIf { it.isNotBlank() }?.let {
                        append(" ")
                        append(t("settings.iconsFetching", it))
                    }
                },
                style = MaterialTheme.typography.bodySmall,
                color = BaluardTheme.colors.textPrimary,
            )
        }

        result?.takeIf { it.isNotBlank() }?.let {
            Text(
                text = it,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }

        BaluardOutlinedButton(
            text = if (busy) t("settings.iconsStop") else t("settings.iconsStart"),
            onClick = {
                if (busy) {
                    repo.faviconBackfillCancel(vault)
                } else {
                    scope.launch {
                        busy = true
                        val start = repo.faviconBackfillStart(vault)
                        val obj = snapshot(start.getOrNull())
                        if (obj == null || obj.str("running") != "true") {
                            busy = false
                            result = obj?.str("error")
                                ?: start.exceptionOrNull()?.message
                                ?: return@launch
                            return@launch
                        }
                        status = obj
                        while (true) {
                            delay(500)
                            val now = snapshot(runCatching { repo.faviconBackfillStatus(vault) }.getOrNull()) ?: continue
                            status = now
                            if (now.str("running") != "true") {
                                busy = false
                                result = summarize(now)
                                onChanged()
                                break
                            }
                        }
                    }
                }
            },
        )
    }
}

@Composable
private fun SettingsCategoryIndex(onSelect: (SettingsCategory) -> Unit) {
    val categories = settingsCategories(
        autofillSupported = AutofillRole.isSupported(),
    )
    BaluardCard(contentPadding = PaddingValues(0.dp)) {
        categories.forEachIndexed { index, category ->
            val icon = when (category) {
                SettingsCategory.Sync -> Icons.Default.CloudSync
                SettingsCategory.Security -> Icons.Default.Shield
                SettingsCategory.Autofill -> Icons.Default.Password
                SettingsCategory.SharedVaults -> Icons.Default.People
                SettingsCategory.DirectSharing -> Icons.Default.Group
                SettingsCategory.Data -> Icons.Default.Save
                SettingsCategory.Vault -> Icons.Default.AccountCircle
                SettingsCategory.About -> Icons.Default.Info
            }
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable { onSelect(category) }
                    .padding(horizontal = 16.dp, vertical = 14.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Box(
                    modifier = Modifier
                        .size(40.dp)
                        .clip(RoundedCornerShape(12.dp))
                        .background(MaterialTheme.colorScheme.primary.copy(alpha = 0.12f)),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(
                        imageVector = icon,
                        contentDescription = null,
                        tint = BaluardTheme.colors.textPrimary,
                        modifier = Modifier.size(21.dp),
                    )
                }
                Spacer(Modifier.width(12.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = t(category.titleKey),
                        style = MaterialTheme.typography.bodyLarge.copy(fontWeight = FontWeight.SemiBold),
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Text(
                        text = t(category.subtitleKey),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Spacer(Modifier.width(8.dp))
                Icon(
                    imageVector = Icons.Default.ChevronRight,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.size(20.dp),
                )
            }
            if (index < categories.lastIndex) {
                BaluardDivider(modifier = Modifier.padding(start = 68.dp))
            }
        }
    }
}

/** G21: encode a picked image and push it as the vault avatar. The
 *  extension was validated by the caller; the core enforces its own
 *  whitelist and the ~256KB decoded cap. */
private fun pickAvatar(
    scope: kotlinx.coroutines.CoroutineScope,
    picked: PickedFile,
    vault: app.baluard.mobile.MobileVault,
    repo: VaultRepository?,
    onDone: (String) -> Unit,
    onErr: (String) -> Unit,
    setBusy: (Boolean) -> Unit,
) {
    setBusy(true)
    scope.launch {
        try {
            kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Default) {
                // Downscale + recompress: phone photos arrive in the
                // megabytes and the core caps the stored avatar.
                val prepared = app.baluard.mobile.platform.prepareAvatarImage(picked.bytes)
                    ?: throw IllegalStateException("bad-type")
                val (bytes, ext) = prepared
                if (bytes.size > 262_144) throw IllegalStateException("too-large")
                @OptIn(ExperimentalEncodingApi::class)
                val b64 = kotlin.io.encoding.Base64.encode(bytes)
                repo?.avatarSet(vault, b64, ext)
                kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Main) {
                    onDone(b64)
                }
            }
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            val msg = e.message ?: ""
            withContext(kotlinx.coroutines.Dispatchers.Main) {
                onErr(
                    when (msg) {
                        "bad-type" -> "bad-type"
                        "too-large" -> "too-large"
                        else -> msg.removePrefix("detail=").ifBlank { "" }
                    },
                )
            }
        }
        setBusy(false)
    }
}

@Composable
private fun SyncModeCard(
    title: String,
    detail: String,
    enabled: Boolean,
    onClick: () -> Unit,
) {
    BaluardCard(
        modifier = Modifier.fillMaxWidth().clickable(onClick = onClick),
        animateSize = false,
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = title,
                    style = MaterialTheme.typography.bodyLarge.copy(fontWeight = FontWeight.SemiBold),
                    color = MaterialTheme.colorScheme.onSurface,
                )
                Spacer(Modifier.height(2.dp))
                Text(
                    text = detail,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            Box(
                modifier = Modifier
                    .clip(RoundedCornerShape(6.dp))
                    .background(
                        if (enabled) MaterialTheme.colorScheme.tertiary.copy(alpha = 0.15f)
                        else MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.3f),
                    )
                    .padding(horizontal = 8.dp, vertical = 3.dp),
            ) {
                Text(
                    text = if (enabled) t("settings.enabled") else t("settings.disabled"),
                    style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.Bold),
                    color = if (enabled) MaterialTheme.colorScheme.tertiary else MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Icon(
                imageVector = Icons.Default.ChevronRight,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}
