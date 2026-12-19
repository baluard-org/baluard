package app.baluard.mobile.settings

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonPrimitive
import app.baluard.mobile.MobileVault
import app.baluard.mobile.data.MobileMemberInfo
import app.baluard.mobile.data.MobilePendingOp
import app.baluard.mobile.data.MobileSpaceSettings
import app.baluard.mobile.data.MobileSpaceStatus
import app.baluard.mobile.data.VaultRepository
import app.baluard.mobile.i18n.t
import app.baluard.mobile.platform.AppPaths
import app.baluard.mobile.platform.copyToClipboard
import app.baluard.mobile.platform.deviceDisplayName
import app.baluard.mobile.ui.components.BaluardDivider
import app.baluard.mobile.ui.components.BaluardPrimaryButton
import app.baluard.mobile.ui.components.BaluardTextField
import app.baluard.mobile.ui.E2eTags
import app.baluard.mobile.ui.e2eTestTagsAsResourceId
import app.baluard.mobile.ui.components.BaluardTopBar
import app.baluard.mobile.ui.components.SectionCard
import app.baluard.mobile.ui.theme.BaluardTheme
import app.baluard.mobile.ui.theme.BaluardMono
import app.baluard.mobile.ui.toast.Toast

/**
 * Shared vault rules, team mode, recovery kit, and admin approvals.
 */
@Composable
fun SpaceScreen(
    vault: MobileVault,
    repo: VaultRepository,
    onBack: () -> Unit = {},
    onSyncNudge: () -> Unit = {},
    onFamilyCreated: (String, MobileVault) -> Unit = { _, _ -> },
) {
    val scope = rememberCoroutineScope()
    var spaceSettings by remember(vault) { mutableStateOf<MobileSpaceSettings?>(null) }
    var spaceBusy by remember(vault) { mutableStateOf(false) }
    var pendingOps by remember(vault) { mutableStateOf(listOf<MobilePendingOp>()) }
    var members by remember(vault) { mutableStateOf<List<MobileMemberInfo>>(emptyList()) }
    var confirmOp by remember(vault) { mutableStateOf<MobilePendingOp?>(null) }

    // BL0132 + audit follow-up: a quorum approver must see WHO gains
    // ownership (display name + key fingerprint) before confirming, so
    // a lookalike display name cannot spoof a teammate.
    fun formatMemberFingerprint(pubkey: String): String {
        val trimmed = pubkey.trim()
        if (trimmed.isEmpty()) return ""
        return if (trimmed.length > 16) "${trimmed.take(8)}…${trimmed.takeLast(8)}" else trimmed
    }

    fun memberLabel(id: String?): String {
        val m = members.firstOrNull { it.id == id } ?: return t("shared.unknownMember", id ?: "")
        val fp = formatMemberFingerprint(m.identityPub)
        return if (fp.isNotEmpty()) "${m.name} ($fp)" else m.name
    }

    fun opSubject(op: MobilePendingOp): String? = when (op.kind) {
        "transfer_ownership" -> memberLabel(op.transferTarget)
        "ownership_claim" -> memberLabel(op.claimantId)
        else -> null
    }
    var spacePolicies by remember(vault) { mutableStateOf(mapOf<String, String>()) }
    var spaceTeam by remember(vault) { mutableStateOf<MobileSpaceStatus?>(null) }
    var teamBusy by remember(vault) { mutableStateOf(false) }
    var showFlipConfirm by remember(vault) { mutableStateOf(false) }
    var flipWord by remember(vault) { mutableStateOf("") }
    var kitEnabled by remember(vault) { mutableStateOf<Boolean?>(null) }
    var kitBusy by remember(vault) { mutableStateOf(false) }
    var kitConfirm by remember(vault) { mutableStateOf<String?>(null) }
    var kitWords by remember(vault) { mutableStateOf<List<String>?>(null) }
    var pendingKitWords by remember(vault) { mutableStateOf<List<String>?>(null) }
    var pendingCreatedFamily by remember(vault) { mutableStateOf<Pair<String, MobileVault>?>(null) }
    var showCreateFamily by remember(vault) { mutableStateOf(false) }
    var familyName by remember(vault) { mutableStateOf("Family") }
    var familyPassword by remember(vault) { mutableStateOf("") }
    var familyConfirm by remember(vault) { mutableStateOf("") }
    var familyBusy by remember(vault) { mutableStateOf(false) }
    var showConvertFamilyConfirm by remember(vault) { mutableStateOf(false) }
    var convertFamilyWord by remember(vault) { mutableStateOf("") }

    LaunchedEffect(vault) {
        spaceSettings = repo.spaceSettingsGet(vault)
        pendingOps = repo.approvalsPending(vault)
        members = repo.listMembers(vault)
        spacePolicies = repo.policiesList(vault)
        spaceTeam = repo.spaceStatus(vault)
        runCatching {
            val json = repo.spaceKitStatus(vault)
            kitEnabled = (Json.parseToJsonElement(json) as? JsonObject)
                ?.get("enabled")?.jsonPrimitive?.content == "true"
        }
    }

    fun runPrepare() {
        if (teamBusy) return
        teamBusy = true
        scope.launch {
            try {
                val r = repo.spacePrepare(vault)
                spaceTeam = repo.spaceStatus(vault)
                when {
                    r == null -> Toast.error(t("error.generic"))
                    r.missing > 0 -> Toast.error(t("space.teamMissing", r.missing.toString()))
                    else -> Toast.success(t("space.teamPrepared"))
                }
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                Toast.error(t("error.generic"))
            } finally {
                teamBusy = false
            }
        }
    }

    fun runFlip() {
        if (teamBusy || flipWord.trim() != "team") return
        teamBusy = true
        scope.launch {
            try {
                repo.spaceFlip(vault)
                spaceTeam = repo.spaceStatus(vault)
                Toast.success(t("space.teamDone"))
                showFlipConfirm = false
                onSyncNudge()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                val raw = e.message ?: ""
                val detail = if (raw.startsWith("detail=")) raw.removePrefix("detail=") else raw
                Toast.error(detail.ifBlank { t("error.generic") })
            } finally {
                teamBusy = false
            }
        }
    }

    fun runCreateFamily() {
        if (familyBusy) return
        val name = familyName.trim()
        if (name.isEmpty()) {
            Toast.error(t("space.familyCreateInvalidName"))
            return
        }
        if (familyPassword.length < 8) {
            Toast.error(t("onboarding.errorMinLength"))
            return
        }
        if (familyPassword != familyConfirm) {
            Toast.error(t("onboarding.errorMismatch"))
            return
        }
        familyBusy = true
        val pw = familyPassword
        scope.launch {
            try {
                val newPath = AppPaths.nextCreatedVaultPath()
                val device = deviceDisplayName().ifBlank { t("onboarding.defaultDeviceName") }
                val res = repo.createVaultWithRecovery(newPath, name, pw, device, family = true)
                familyPassword = ""
                familyConfirm = ""
                showCreateFamily = false
                pendingCreatedFamily = newPath to res.vault
                val recovery = res.recoveryPhrase.phrase.trim().split(Regex("\\s+"))
                val extraKit = res.kitPhrase
                    ?.takeIf { it.isNotBlank() && it.trim() != res.recoveryPhrase.phrase.trim() }
                    ?.trim()?.split(Regex("\\s+"))
                pendingKitWords = extraKit
                kitWords = recovery
                Toast.success(t("space.familyCreateDone"))
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                val raw = e.message ?: ""
                val detail = if (raw.startsWith("detail=")) raw.removePrefix("detail=") else raw
                Toast.error(detail.ifBlank { t("error.generic") })
            } finally {
                familyBusy = false
            }
        }
    }

    fun runConvertFamily() {
        if (teamBusy || convertFamilyWord.trim() != "family") return
        teamBusy = true
        scope.launch {
            try {
                val r = repo.spaceConvertFamily(vault)
                spaceTeam = repo.spaceStatus(vault)
                spaceSettings = repo.spaceSettingsGet(vault)
                showConvertFamilyConfirm = false
                if (!r.kitPhrase.isNullOrBlank()) {
                    kitWords = r.kitPhrase.trim().split(Regex("\\s+"))
                    kitEnabled = true
                }
                Toast.success(t("space.familyConvertDone"))
                onSyncNudge()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                val raw = e.message ?: ""
                val detail = if (raw.startsWith("detail=")) raw.removePrefix("detail=") else raw
                Toast.error(detail.ifBlank { t("error.generic") })
            } finally {
                teamBusy = false
            }
        }
    }

    fun setSpace(
        inviteAuthority: String? = null,
        allowViewerExport: Boolean? = null,
        guestEnabled: Boolean? = null,
        trashPolicy: String? = null,
        joinApproval: String? = null,
        quorumAdminOps: ULong? = null,
        collectionCreateAuthority: String? = null,
    ) {
        if (spaceBusy) return
        if (inviteAuthority != null && spaceSettings?.inviteAuthority == inviteAuthority) return
        if (trashPolicy != null && spaceSettings?.trashPolicy == trashPolicy) return
        if (joinApproval != null && spaceSettings?.joinApproval == joinApproval) return
        if (quorumAdminOps != null && spaceSettings?.quorumAdminOps == quorumAdminOps.toInt()) return
        if (collectionCreateAuthority != null && spaceSettings?.collectionCreateAuthority == collectionCreateAuthority) return
        spaceBusy = true
        scope.launch {
            try {
                repo.spaceSettingsSet(
                    vault,
                    inviteAuthority,
                    allowViewerExport,
                    guestEnabled,
                    trashPolicy,
                    joinApproval,
                    quorumAdminOps,
                    collectionCreateAuthority,
                )
                spaceSettings = repo.spaceSettingsGet(vault)
                pendingOps = repo.approvalsPending(vault)
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                Toast.error(t("error.generic"))
            } finally {
                spaceBusy = false
            }
        }
    }

    Scaffold(
        topBar = { BaluardTopBar(title = t("space.title"), onBack = onBack) },
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            SectionCard(title = t("space.title")) {
                Text(t("space.familyLabel"), style = MaterialTheme.typography.bodyMedium)
                Text(
                    text = if (spaceTeam?.purpose == "family") t("space.familyOn") else t("space.familyOff"),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Spacer(Modifier.height(8.dp))
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    BaluardPrimaryButton(
                        text = t("space.familyCreateBtn"),
                        enabled = !familyBusy,
                        onClick = {
                            familyName = "Family"
                            familyPassword = ""
                            familyConfirm = ""
                            showCreateFamily = true
                        },
                        modifier = Modifier.fillMaxWidth().testTag(E2eTags.SPACE_FAMILY_CREATE),
                    )
                    if (spaceTeam != null && !spaceTeam!!.flipped && !spaceTeam!!.isPair &&
                        (spaceTeam!!.purpose.isEmpty() || spaceTeam!!.purpose == "family")
                    ) {
                        OutlinedButton(
                            enabled = !teamBusy,
                            onClick = {
                                convertFamilyWord = ""
                                showConvertFamilyConfirm = true
                            },
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(t("space.familyConvertBtn"))
                        }
                    }
                }
                if (showCreateFamily) {
                    AlertDialog(
                        // Dialog windows do not inherit the activity root's
                        // testTagsAsResourceId; Maestro needs it set here to
                        // see the dialog's tags.
                        modifier = Modifier.e2eTestTagsAsResourceId(),
                        onDismissRequest = { if (!familyBusy) showCreateFamily = false },
                        title = { Text(t("space.familyCreateTitle")) },
                        text = {
                            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                Text(t("space.familyCreateDesc"))
                                BaluardTextField(
                                    value = familyName,
                                    onValueChange = { familyName = it },
                                    label = t("onboarding.vaultName"),
                                    enabled = !familyBusy,
                                    modifier = Modifier.testTag(E2eTags.SPACE_FAMILY_NAME),
                                )
                                BaluardTextField(
                                    value = familyPassword,
                                    onValueChange = { familyPassword = it },
                                    label = t("onboarding.kitPassword"),
                                    isPassword = true,
                                    enabled = !familyBusy,
                                    modifier = Modifier.testTag(E2eTags.SPACE_FAMILY_PASSWORD),
                                )
                                BaluardTextField(
                                    value = familyConfirm,
                                    onValueChange = { familyConfirm = it },
                                    label = t("onboarding.confirmPassword"),
                                    isPassword = true,
                                    enabled = !familyBusy,
                                    modifier = Modifier.testTag(E2eTags.SPACE_FAMILY_CONFIRM),
                                )
                            }
                        },
                        confirmButton = {
                            TextButton(
                                enabled = !familyBusy,
                                onClick = { runCreateFamily() },
                                modifier = Modifier.testTag(E2eTags.SPACE_FAMILY_SUBMIT),
                            ) { Text(t("space.familyCreateBtn")) }
                        },
                        dismissButton = {
                            TextButton(enabled = !familyBusy, onClick = { showCreateFamily = false }) {
                                Text(t("common.cancel"))
                            }
                        },
                    )
                }
                if (showConvertFamilyConfirm) {
                    AlertDialog(
                        onDismissRequest = { if (!teamBusy) showConvertFamilyConfirm = false },
                        title = { Text(t("space.familyConvertConfirmTitle")) },
                        text = {
                            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                Text(t("space.familyConvertConfirmBody"))
                                BaluardTextField(
                                    value = convertFamilyWord,
                                    onValueChange = { convertFamilyWord = it },
                                    label = t("space.familyConvertConfirmWord"),
                                )
                            }
                        },
                        confirmButton = {
                            TextButton(
                                enabled = !teamBusy && convertFamilyWord.trim() == "family",
                                onClick = { runConvertFamily() },
                            ) { Text(t("space.familyConvertBtn")) }
                        },
                        dismissButton = {
                            TextButton(enabled = !teamBusy, onClick = { showConvertFamilyConfirm = false }) {
                                Text(t("common.cancel"))
                            }
                        },
                    )
                }

                BaluardDivider(modifier = Modifier.padding(vertical = 12.dp))
                Text(t("space.teamLabel"), style = MaterialTheme.typography.bodyMedium)
                if (spaceTeam?.flipped == true) {
                    Text(
                        text = t("space.teamOn"),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    if (spaceTeam?.needsRotation == true) {
                        Text(
                            text = t("space.teamNeedsRotation"),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.error,
                        )
                    }
                } else {
                    Text(
                        text = t("space.teamOff"),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    val missing = spaceTeam?.missingWrapPubkey ?: 0
                    if (missing > 0) {
                        Text(
                            text = t("space.teamMissing", missing.toString()),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.error,
                        )
                    }
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(
                            enabled = !teamBusy && spaceTeam != null,
                            onClick = { runPrepare() },
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(t("space.teamPrepare"))
                        }
                        OutlinedButton(
                            enabled = !teamBusy && spaceTeam?.prepared == true && missing == 0,
                            onClick = {
                                flipWord = ""
                                showFlipConfirm = true
                            },
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(t("space.teamUpgrade"))
                        }
                    }
                }
                confirmOp?.let { op ->
                    AlertDialog(
                        onDismissRequest = { confirmOp = null },
                        title = { Text(t("space.pendingConfirmTitle")) },
                        text = {
                            Text(
                                t(
                                    "space.pendingConfirmBody",
                                    t(s4OpLabel(op.kind)),
                                    opSubject(op) ?: t("shared.unknownMember", ""),
                                ),
                                style = MaterialTheme.typography.bodyMedium,
                            )
                        },
                        confirmButton = {
                            TextButton(onClick = {
                                val target = op
                                confirmOp = null
                                scope.launch {
                                    try {
                                        val to = target.transferTarget
                                        val claimant = target.claimantId
                                        when {
                                            target.kind == "transfer_ownership" && to != null -> {
                                                repo.memberTransfer(vault, to)
                                                pendingOps = repo.approvalsPending(vault)
                                            }
                                            target.kind == "ownership_claim" && claimant != null -> {
                                                repo.memberClaim(vault, claimant)
                                                pendingOps = repo.approvalsPending(vault)
                                            }
                                            else -> Toast.error(t("shared.unknownMember", ""))
                                        }
                                    } catch (e: CancellationException) {
                                        throw e
                                    } catch (e: Exception) {
                                        Toast.error(e.message ?: t("error.generic"))
                                    }
                                }
                            }) { Text(t("people.approve")) }
                        },
                        dismissButton = {
                            TextButton(onClick = { confirmOp = null }) {
                                Text(t("common.cancel"))
                            }
                        },
                    )
                }
                if (showFlipConfirm) {
                    AlertDialog(
                        onDismissRequest = { if (!teamBusy) showFlipConfirm = false },
                        title = { Text(t("space.teamConfirmTitle")) },
                        text = {
                            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                Text(t("space.teamConfirmBody"))
                                BaluardTextField(
                                    value = flipWord,
                                    onValueChange = { flipWord = it },
                                    label = t("space.teamConfirmWord"),
                                )
                            }
                        },
                        confirmButton = {
                            TextButton(
                                enabled = !teamBusy && flipWord.trim() == "team",
                                onClick = { runFlip() },
                            ) { Text(t("space.teamUpgrade")) }
                        },
                        dismissButton = {
                            TextButton(enabled = !teamBusy, onClick = { showFlipConfirm = false }) {
                                Text(t("common.cancel"))
                            }
                        },
                    )
                }

                BaluardDivider(modifier = Modifier.padding(vertical = 12.dp))
                Text(text = t("space.inviteAuthorityLabel"), style = MaterialTheme.typography.bodyMedium)
                Text(
                    text = t("space.inviteAuthorityDesc"),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        enabled = !spaceBusy,
                        onClick = { setSpace(inviteAuthority = "admins") },
                        modifier = Modifier.fillMaxWidth(),
                    ) { Text(t("space.authorityAdmins")) }
                    OutlinedButton(
                        enabled = !spaceBusy,
                        onClick = { setSpace(inviteAuthority = "owners") },
                        modifier = Modifier.fillMaxWidth(),
                    ) { Text(t("space.authorityOwners")) }
                }
                if (spaceSettings != null) {
                    Text(
                        text = t(
                            if (spaceSettings!!.inviteAuthority == "owners") "space.authorityOwners"
                            else "space.authorityAdmins",
                        ),
                        style = MaterialTheme.typography.bodySmall,
                    )
                }

                BaluardDivider(modifier = Modifier.padding(vertical = 12.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(Modifier.weight(1f)) {
                        Text(t("space.viewerExportLabel"), style = MaterialTheme.typography.bodyMedium)
                        Text(
                            text = t("space.viewerExportDesc"),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    Switch(
                        enabled = !spaceBusy && spaceSettings != null,
                        checked = spaceSettings?.allowViewerExport == true,
                        onCheckedChange = { setSpace(allowViewerExport = it) },
                    )
                }

                BaluardDivider(modifier = Modifier.padding(vertical = 12.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(Modifier.weight(1f)) {
                        Text(t("space.guestLabel"), style = MaterialTheme.typography.bodyMedium)
                        Text(
                            text = t("space.guestDesc"),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    Switch(
                        enabled = !spaceBusy && spaceSettings != null,
                        checked = spaceSettings?.guestEnabled == true,
                        onCheckedChange = { setSpace(guestEnabled = it) },
                    )
                }

                BaluardDivider(modifier = Modifier.padding(vertical = 12.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(Modifier.weight(1f)) {
                        Text(t("space.kitLabel"), style = MaterialTheme.typography.bodyMedium)
                        Text(
                            text = t("space.kitDesc"),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    val kitRunEnable: () -> Unit = kitRunEnable@{
                        kitBusy = true
                        scope.launch {
                            try {
                                val json = repo.spaceKitEnable(vault)
                                val words = (Json.parseToJsonElement(json) as? JsonObject)
                                    ?.get("phrase")?.jsonPrimitive?.content
                                    ?.trim()?.split(Regex("\\s+")).orEmpty()
                                kitWords = if (words.size == 24) words else null
                                kitEnabled = true
                            } catch (e: CancellationException) {
                                throw e
                            } catch (e: Exception) {
                                Toast.error(e.message ?: t("space.kitFailed"))
                            }
                            kitBusy = false
                        }
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        TextButton(
                            enabled = !kitBusy && kitEnabled != null,
                            onClick = { kitRunEnable() },
                        ) {
                            Text(
                                when (kitEnabled) {
                                    true -> t("space.kitReplace")
                                    false -> t("space.kitEnable")
                                    null -> t("common.loading")
                                },
                            )
                        }
                        if (kitEnabled == true) {
                            TextButton(
                                enabled = !kitBusy,
                                onClick = { kitConfirm = "disable" },
                            ) { Text(t("space.kitDisable"), color = MaterialTheme.colorScheme.error) }
                        }
                    }
                }
                if (kitEnabled == false) {
                    Text(
                        t("space.kitOffHint"),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }

                if (kitConfirm == "disable") {
                    AlertDialog(
                        onDismissRequest = { if (!kitBusy) kitConfirm = null },
                        title = { Text(t("space.kitDisableTitle")) },
                        text = { Text(t("space.kitDisableBody")) },
                        confirmButton = {
                            TextButton(enabled = !kitBusy, onClick = {
                                kitBusy = true
                                scope.launch {
                                    try {
                                        repo.spaceKitDisable(vault)
                                        kitEnabled = false
                                        Toast.success(t("space.kitDisabled"))
                                    } catch (e: CancellationException) {
                                        throw e
                                    } catch (e: Exception) {
                                        Toast.error(e.message ?: t("space.kitFailed"))
                                    }
                                    kitBusy = false
                                    kitConfirm = null
                                }
                            }) { Text(t("space.kitDisable"), color = MaterialTheme.colorScheme.error) }
                        },
                        dismissButton = {
                            TextButton(onClick = { kitConfirm = null }) { Text(t("common.cancel")) }
                        },
                    )
                }

                kitWords?.let { words ->
                    AlertDialog(
                        onDismissRequest = {},
                        title = { Text(t("space.kitPhraseTitle")) },
                        text = {
                            Column {
                                Text(
                                    t("space.kitPhraseBody"),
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
                            TextButton(onClick = {
                                copyToClipboard(words.joinToString(" "))
                                Toast.success(t("common.copied"))
                            }) { Text(t("recovery.copyPhrase")) }
                        },
                        dismissButton = {
                            TextButton(onClick = {
                                val nextKit = pendingKitWords
                                if (nextKit != null) {
                                    pendingKitWords = null
                                    kitWords = nextKit
                                    return@TextButton
                                }
                                kitWords = null
                                val created = pendingCreatedFamily
                                pendingCreatedFamily = null
                                if (created != null) {
                                    onFamilyCreated(created.first, created.second)
                                }
                            }) { Text(t("common.done")) }
                        },
                    )
                }

                BaluardDivider(modifier = Modifier.padding(vertical = 12.dp))
                Text(t("space.trashPolicyLabel"), style = MaterialTheme.typography.bodyMedium)
                Text(
                    text = t("space.trashPolicyDesc"),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        enabled = !spaceBusy,
                        onClick = { setSpace(trashPolicy = "write_scope_can_trash") },
                    ) { Text(t("space.trashWriteScope")) }
                    OutlinedButton(
                        enabled = !spaceBusy,
                        onClick = { setSpace(trashPolicy = "admins_only") },
                    ) { Text(t("space.trashAdminsOnly")) }
                }
                if (spaceSettings != null) {
                    Text(
                        text = t(
                            if (spaceSettings!!.trashPolicy == "admins_only") "space.trashAdminsOnly"
                            else "space.trashWriteScope",
                        ),
                        style = MaterialTheme.typography.bodySmall,
                    )
                }

                BaluardDivider(modifier = Modifier.padding(vertical = 12.dp))
                Text(t("space.joinApprovalLabel"), style = MaterialTheme.typography.bodyMedium)
                Text(
                    text = t("space.joinApprovalDesc"),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        enabled = !spaceBusy,
                        onClick = { setSpace(joinApproval = "manual") },
                    ) { Text(t("space.joinManual")) }
                    OutlinedButton(
                        enabled = !spaceBusy,
                        onClick = { setSpace(joinApproval = "code") },
                    ) { Text(t("space.joinCode")) }
                }
                if (spaceSettings != null) {
                    Text(
                        text = t(
                            if (spaceSettings!!.joinApproval == "code") "space.joinCode"
                            else "space.joinManual",
                        ),
                        style = MaterialTheme.typography.bodySmall,
                    )
                }

                BaluardDivider(modifier = Modifier.padding(vertical = 12.dp))
                Text(t("space.quorumLabel"), style = MaterialTheme.typography.bodyMedium)
                Text(
                    text = t("space.quorumDesc"),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    listOf(1UL, 2UL, 3UL).forEach { n ->
                        OutlinedButton(
                            enabled = !spaceBusy,
                            onClick = { setSpace(quorumAdminOps = n) },
                        ) { Text(n.toString()) }
                    }
                }
                if (spaceSettings != null) {
                    Text(
                        text = t("space.quorumCurrent", spaceSettings!!.quorumAdminOps),
                        style = MaterialTheme.typography.bodySmall,
                    )
                }

                BaluardDivider(modifier = Modifier.padding(vertical = 12.dp))
                Text(t("space.createAuthLabel"), style = MaterialTheme.typography.bodyMedium)
                Text(
                    text = t("space.createAuthDesc"),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        enabled = !spaceBusy,
                        onClick = { setSpace(collectionCreateAuthority = "admins") },
                    ) { Text(t("space.createAdmins")) }
                    OutlinedButton(
                        enabled = !spaceBusy,
                        onClick = { setSpace(collectionCreateAuthority = "editors") },
                    ) { Text(t("space.createEditors")) }
                }
                if (spaceSettings != null) {
                    Text(
                        text = t(
                            if (spaceSettings!!.collectionCreateAuthority == "editors") "space.createEditors"
                            else "space.createAdmins",
                        ),
                        style = MaterialTheme.typography.bodySmall,
                    )
                }

                val policyDiffs = spacePolicies.entries.mapNotNull { (key, rec) ->
                    val label = when (key) {
                        "space_invite_authority" -> t("space.inviteAuthorityLabel")
                        "allow_viewer_export" -> t("space.viewerExportLabel")
                        "guest_enabled" -> t("space.guestLabel")
                        "trash_policy" -> t("space.trashPolicyLabel")
                        "join_approval" -> t("space.joinApprovalLabel")
                        "quorum_admin_ops" -> t("space.quorumLabel")
                        "collection_create_authority" -> t("space.createAuthLabel")
                        else -> return@mapNotNull null
                    }
                    val current = when (key) {
                        "space_invite_authority" -> spaceSettings?.inviteAuthority
                        "allow_viewer_export" -> spaceSettings?.allowViewerExport?.toString()
                        "guest_enabled" -> spaceSettings?.guestEnabled?.toString()
                        "trash_policy" -> spaceSettings?.trashPolicy
                        "join_approval" -> spaceSettings?.joinApproval
                        "quorum_admin_ops" -> spaceSettings?.quorumAdminOps?.toString()
                        "collection_create_authority" -> spaceSettings?.collectionCreateAuthority
                        else -> null
                    }
                    val recLabel = when (rec) {
                        "admins" -> t("space.authorityAdmins")
                        "owners" -> t("space.authorityOwners")
                        "editors" -> t("space.createEditors")
                        "write_scope_can_trash" -> t("space.trashWriteScope")
                        "admins_only" -> t("space.trashAdminsOnly")
                        "manual" -> t("space.joinManual")
                        "code" -> t("space.joinCode")
                        "true" -> t("settings.enabled")
                        "false" -> t("settings.disabled")
                        else -> rec
                    }
                    if (current != null && current != rec) label to recLabel else null
                }
                if (policyDiffs.isNotEmpty()) {
                    Spacer(Modifier.height(8.dp))
                    Text(t("space.policyTitle"), style = MaterialTheme.typography.bodyMedium)
                    policyDiffs.forEach { (label, rec) ->
                        Text(
                            text = t("space.policyHint", "$label: $rec"),
                            style = MaterialTheme.typography.bodySmall,
                            color = BaluardTheme.colors.textPrimary,
                        )
                    }
                }

                if (pendingOps.isNotEmpty()) {
                    Spacer(Modifier.height(8.dp))
                    Text(t("space.pendingTitle"), style = MaterialTheme.typography.bodyMedium)
                    pendingOps.forEach { op ->
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Text(
                                text = buildString {
                                    append(t(s4OpLabel(op.kind)))
                                    opSubject(op)?.let { append(" — ").append(it) }
                                },
                                style = MaterialTheme.typography.bodySmall,
                            )
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Text(
                                    text = t("space.pendingItem", op.approvals, op.required),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                if (op.kind == "ownership_claim" && op.claimantId != null) {
                                    TextButton(onClick = { confirmOp = op }) {
                                        Text(t("people.approve"))
                                    }
                                }
                                if (op.kind == "kit.replace" || op.kind == "kit.disable") {
                                    TextButton(onClick = {
                                        scope.launch {
                                            try {
                                                if (op.kind == "kit.replace") {
                                                    val json = repo.spaceKitEnable(vault)
                                                    val words = (Json.parseToJsonElement(json) as? JsonObject)
                                                        ?.get("phrase")?.jsonPrimitive?.content
                                                        ?.trim()?.split(Regex("\\s+")).orEmpty()
                                                    kitWords = if (words.size == 24) words else null
                                                    kitEnabled = true
                                                } else {
                                                    repo.spaceKitDisable(vault)
                                                    kitEnabled = false
                                                }
                                                pendingOps = repo.approvalsPending(vault)
                                                Toast.success(t("space.kitConfirmed"))
                                            } catch (e: CancellationException) {
                                                throw e
                                            } catch (e: Exception) {
                                                Toast.error(e.message ?: t("space.kitFailed"))
                                            }
                                        }
                                    }) { Text(t("people.approve")) }
                                }
                                if (op.kind == "transfer_ownership" && op.transferTarget != null) {
                                    TextButton(onClick = { confirmOp = op }) {
                                        Text(t("people.approve"))
                                    }
                                }
                            }
                        }
                    }
                }

                BaluardDivider(modifier = Modifier.padding(vertical = 12.dp))
                Text(t("space.restorePolicyLabel"), style = MaterialTheme.typography.bodyMedium)
                Text(
                    text = t("space.restorePolicyDesc"),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Text(
                    text = t("space.restoreAdminsOnly"),
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        }
    }
}
