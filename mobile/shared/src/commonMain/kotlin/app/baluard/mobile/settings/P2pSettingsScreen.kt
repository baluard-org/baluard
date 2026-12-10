package app.baluard.mobile.settings

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.TextButton
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.width
import app.baluard.mobile.MobileVault
import app.baluard.mobile.data.VaultRepository
import app.baluard.mobile.i18n.t
import app.baluard.mobile.monetization.Entitlements
import app.baluard.mobile.platform.TetherQrScannerDialog
import app.baluard.mobile.platform.TetherScanStrings
import app.baluard.mobile.platform.Clock
import app.baluard.mobile.platform.copyToClipboard
import app.baluard.mobile.tether.TetherPairingFlow
import app.baluard.mobile.tether.TetherSasPrompt
import app.baluard.mobile.tether.TetherStore
import app.baluard.mobile.ui.components.BaluardOutlinedButton
import app.baluard.mobile.ui.components.BaluardTextField
import app.baluard.mobile.ui.components.BaluardTopBar
import app.baluard.mobile.ui.components.SectionCard
import app.baluard.mobile.ui.components.UpgradeSheet
import app.baluard.mobile.ui.toast.Toast
import app.baluard.mobile.ui.theme.BaluardMono
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.channels.Channel
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull

/** One rostered peer in the P2P status card: NodeId plus liveness stamp. */
private data class P2pPeerUi(val nodeId: String, val lastSeenMs: Long?)

/** Relative liveness label for a peer's last-seen stamp. */
private fun p2pLastSeenLabel(lastSeenMs: Long?): String = when {
    lastSeenMs == null -> t("settings.p2pPeerNever")
    else -> {
        val minutes = ((Clock.currentTimeMillis() - lastSeenMs) / 60_000L).coerceAtLeast(1L)
        when {
            minutes < 60L -> t("settings.p2pSeenMinutes", minutes)
            minutes < 60L * 24L -> t("settings.p2pSeenHours", minutes / 60L)
            else -> t("settings.p2pSeenDays", minutes / (60L * 24L))
        }
    }
}

/**
 * Direct peer-to-peer sync (ADR 0113) plus the browser pairing surface
 * (tether, ADR 0114): the P2P half of the Sync settings, reached from
 * Sync > P2P.
 */
@Composable
fun P2pSettingsScreen(
    vault: MobileVault,
    repo: VaultRepository,
    onBack: () -> Unit = {},
    onSyncNudge: () -> Unit = {},
) {
    val scope = rememberCoroutineScope()
    var p2pRunning by remember { mutableStateOf(false) }
    var p2pNodeId by remember { mutableStateOf<String?>(null) }
    var p2pPeers by remember { mutableStateOf(listOf<P2pPeerUi>()) }
    var p2pPeer by remember { mutableStateOf("") }
    var p2pBusy by remember { mutableStateOf(false) }
    val loadP2pStatus: () -> Unit = {
        scope.launch {
            runCatching {
                val raw = repo.p2pStatus(vault)
                val obj = Json.parseToJsonElement(raw) as? JsonObject
                p2pRunning = obj?.get("running")?.jsonPrimitive?.content == "true"
                p2pNodeId = (obj?.get("node_id") as? JsonPrimitive)?.takeIf { it.isString }?.content
                p2pPeers = (obj?.get("peers") as? JsonArray)?.mapNotNull { entry ->
                    val peer = entry as? JsonObject ?: return@mapNotNull null
                    val id = (peer["node_id"] as? JsonPrimitive)?.takeIf { it.isString }?.content
                        ?: return@mapNotNull null
                    P2pPeerUi(id, (peer["last_seen_ms"] as? JsonPrimitive)?.longOrNull)
                } ?: emptyList()
            }
        }
    }
    LaunchedEffect(vault) { loadP2pStatus() }

    Scaffold(
        topBar = {
            BaluardTopBar(
                title = t("settings.p2pTitle"),
                onBack = onBack,
            )
        },
    ) { pad ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(pad)
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            val entitlement by Entitlements.state.collectAsState()
            var showP2pUpgrade by remember { mutableStateOf(false) }

            SectionCard(title = t("settings.p2pTitle")) {
                if (!entitlement.p2pUnlocked) {
                    Text(
                        t("settings.p2pUpgradeBody"),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Spacer(Modifier.height(8.dp))
                    BaluardOutlinedButton(
                        text = t("upgrade.subscribe"),
                        onClick = { showP2pUpgrade = true },
                        modifier = Modifier.fillMaxWidth(),
                    )
                } else {
                Text(
                    t("settings.p2pHint"),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Spacer(Modifier.height(6.dp))
                BaluardOutlinedButton(
                    text = if (p2pRunning) t("settings.p2pDisable") else t("settings.p2pEnable"),
                    onClick = {
                        scope.launch {
                            p2pBusy = true
                            try {
                                if (p2pRunning) {
                                    repo.p2pDisable(vault)
                                    p2pRunning = false
                                    p2pNodeId = null
                                    p2pPeers = emptyList()
                                } else {
                                    p2pNodeId = repo.p2pEnable(vault)
                                    p2pRunning = true
                                    loadP2pStatus()
                                }
                            } catch (e: CancellationException) {
                                throw e
                            } catch (e: Exception) {
                                Toast.error((e.message ?: "").removePrefix("detail="))
                            } finally {
                                p2pBusy = false
                            }
                        }
                    },
                    enabled = !p2pBusy,
                    modifier = Modifier.fillMaxWidth(),
                )
                if (p2pRunning) {
                    Spacer(Modifier.height(8.dp))
                    Text(
                        t("settings.p2pNoRecoveryWarn"),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                    )
                    p2pNodeId?.let { nid ->
                        var copied by remember(nid) { mutableStateOf(false) }
                        Spacer(Modifier.height(6.dp))
                        Text(
                            t("settings.p2pNodeIdLabel"),
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        Spacer(Modifier.height(4.dp))
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .background(
                                    MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f),
                                    RoundedCornerShape(8.dp),
                                )
                                .border(
                                    1.dp,
                                    MaterialTheme.colorScheme.outlineVariant,
                                    RoundedCornerShape(8.dp),
                                )
                                .padding(start = 12.dp, top = 6.dp, bottom = 6.dp, end = 4.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            SelectionContainer(modifier = Modifier.weight(1f)) {
                                Text(
                                    nid,
                                    style = MaterialTheme.typography.bodySmall.copy(fontFamily = BaluardMono),
                                    color = MaterialTheme.colorScheme.onSurface,
                                )
                            }
                            IconButton(
                                onClick = {
                                    copyToClipboard(nid)
                                    copied = true
                                    scope.launch {
                                        delay(2000)
                                        copied = false
                                    }
                                },
                            ) {
                                Icon(
                                    imageVector = if (copied) Icons.Default.Check else Icons.Default.ContentCopy,
                                    contentDescription = t("common.copy"),
                                    tint = if (copied) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                                    modifier = Modifier.size(18.dp),
                                )
                            }
                        }
                    }
                    if (p2pPeers.isNotEmpty()) {
                        Spacer(Modifier.height(8.dp))
                        Text(
                            t("settings.p2pPeersLabel"),
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        p2pPeers.forEach { peer ->
                            Spacer(Modifier.height(4.dp))
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .background(
                                        MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f),
                                        RoundedCornerShape(8.dp),
                                    )
                                    .border(
                                        1.dp,
                                        MaterialTheme.colorScheme.outlineVariant,
                                        RoundedCornerShape(8.dp),
                                    )
                                    .padding(horizontal = 12.dp, vertical = 6.dp),
                            ) {
                                SelectionContainer {
                                    Text(
                                        peer.nodeId,
                                        style = MaterialTheme.typography.bodySmall.copy(fontFamily = BaluardMono),
                                        color = MaterialTheme.colorScheme.onSurface,
                                    )
                                }
                                Text(
                                    p2pLastSeenLabel(peer.lastSeenMs),
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                    }
                    Spacer(Modifier.height(8.dp))
                    BaluardTextField(
                        value = p2pPeer,
                        onValueChange = { p2pPeer = it },
                        label = t("settings.p2pPeerPlaceholder"),
                        singleLine = true,
                    )
                    Spacer(Modifier.height(6.dp))
                    BaluardOutlinedButton(
                        text = t("settings.p2pSyncNow"),
                        onClick = {
                            scope.launch {
                                p2pBusy = true
                                try {
                                    repo.p2pSync(vault, p2pPeer.trim())
                                    Toast.success(t("settings.p2pSynced"))
                                    p2pPeer = ""
                                    loadP2pStatus()
                                    onSyncNudge()
                                } catch (e: CancellationException) {
                                    throw e
                                } catch (e: Exception) {
                                    Toast.error((e.message ?: "").removePrefix("detail="))
                                } finally {
                                    p2pBusy = false
                                }
                            }
                        },
                        enabled = !p2pBusy && p2pPeer.isNotBlank(),
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
                }
            }
            UpgradeSheet(shown = showP2pUpgrade, onDismiss = { showP2pUpgrade = false })

            PairedBrowsersCard()

        }
    }
}

/**
 * Phone pairing for the browser extension (tether, ADR 0114). Scans
 * the extension's QR, runs the SAS confirmation, and keeps the NK
 * session echo alive while the app is foregrounded.
 */
@Composable
private fun PairedBrowsersCard() {
    val scope = rememberCoroutineScope()
    var record by remember { mutableStateOf(TetherStore.record) }
    LaunchedEffect(Unit) { TetherStore.resumeIfNeeded() }
    var busy by remember { mutableStateOf(false) }
    var status by remember { mutableStateOf<String?>(null) }
    var sas by remember { mutableStateOf<TetherSasPrompt?>(null) }
    var scanning by remember { mutableStateOf(false) }
    var sasChannel by remember { mutableStateOf<Channel<Boolean>?>(null) }

    fun startPairing(qr: ByteArray) {
        if (busy) return
        busy = true
        scope.launch {
            val channel = Channel<Boolean>(Channel.UNLIMITED)
            sasChannel = channel
            status = null
            val flow = TetherPairingFlow()
            try {
                val result = flow.pair(qr) { prompt ->
                    sas = prompt
                    channel.receive()
                }
                // The store owns the serve loop on a process scope;
                // starting a second loop here would fight it for the
                // two-party relay room (review N2).
                TetherStore.attach(flow, result)
                record = result
                status = t("settings.tetherListening")
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                status = t("settings.tetherFailed", (e.message ?: "error"))
                flow.close()
            } finally {
                busy = false
                sas = null
                sasChannel = null
            }
        }
    }

    SectionCard(title = t("settings.tetherTitle")) {
        Text(
            t("settings.tetherHint"),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        record?.let { rec ->
            Spacer(Modifier.height(8.dp))
            Text(
                t("settings.tetherPaired", rec.label.ifEmpty { "browser" }),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurface,
            )
            Text(
                t("settings.tetherPairingId", rec.pairingIdB64.take(8)),
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        status?.let { msg ->
            Spacer(Modifier.height(6.dp))
            Text(
                msg,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        if (TetherStore.unreachable) {
            Spacer(Modifier.height(6.dp))
            Text(
                t("settings.tetherUnreachable"),
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.error,
            )
        }
        Spacer(Modifier.height(8.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            BaluardOutlinedButton(
                text = t("settings.tetherScan"),
                onClick = { scanning = true },
                enabled = !busy,
                modifier = Modifier.weight(1f),
            )
            if (record != null) {
                BaluardOutlinedButton(
                    text = t("settings.tetherRemove"),
                    onClick = {
                        TetherStore.remove()
                        record = null
                        status = null
                    },
                    modifier = Modifier.weight(1f),
                )
            }
        }

        if (scanning) {
            TetherQrScannerDialog(
                onResult = { bytes ->
                    scanning = false
                    if (bytes != null) startPairing(bytes)
                },
                onDismiss = { scanning = false },
                strings = TetherScanStrings(
                    title = t("settings.tetherScanTitle"),
                    cancel = t("settings.tetherScanCancel"),
                    permissionNeeded = t("settings.tetherScanPermission"),
                    retry = t("settings.tetherScanRetry"),
                ),
            )
        }

        sas?.let { prompt ->
            val onDecision: (Boolean) -> Unit = { approved ->
                sas = null
                scope.launch { sasChannel?.send(approved) }
            }
            AlertDialog(
                onDismissRequest = { onDecision(false) },
                title = { Text(t("settings.tetherSasTitle")) },
                text = {
                    Column {
                        Text(
                            prompt.digits,
                            style = MaterialTheme.typography.headlineSmall.copy(fontFamily = BaluardMono),
                            color = MaterialTheme.colorScheme.onSurface,
                        )
                        Spacer(Modifier.height(4.dp))
                        Text(
                            t("settings.tetherSasFingerprint", prompt.fingerprint),
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        Spacer(Modifier.height(8.dp))
                        Text(
                            t("settings.tetherSasHint"),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                },
                confirmButton = {
                    TextButton(onClick = { onDecision(true) }) { Text(t("settings.tetherConfirm")) }
                },
                dismissButton = {
                    TextButton(onClick = { onDecision(false) }) { Text(t("settings.tetherDeny")) }
                },
            )
        }
    }
}
