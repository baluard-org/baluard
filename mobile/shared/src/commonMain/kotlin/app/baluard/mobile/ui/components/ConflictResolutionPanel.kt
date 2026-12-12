package app.baluard.mobile.ui.components

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.Info
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import app.baluard.mobile.i18n.t
import app.baluard.mobile.sync.ConflictVerdict
import app.baluard.mobile.sync.PendingConflictDto

/**
 * Conflict decision overlay (B4; Compose port of the desktop
 * ConflictResolutionPanel). Rendered on top of the app by `App.kt` whenever
 * [ConflictViewModel.current] is non-null — a paused conflict blocks the sync
 * cycle, so the decision is unavoidable by design.
 *
 * Cross-epoch conflicts ([PendingConflictDto.crossEpoch]) hide "keep both":
 * the runtime cannot decrypt the unreachable side, so cloning it would
 * produce garbage; only the raw-blob verdicts are safe.
 */
@Composable
fun ConflictResolutionPanel(
    conflict: PendingConflictDto,
    queued: Int,
    resolving: Boolean,
    error: String?,
    onVerdict: (ConflictVerdict) -> Unit,
    onRetry: () -> Unit = {},
) {
    // Expanded state survives rotation and resets per head conflict.
    var showFiles by rememberSaveable(conflict.cipherId, conflict.count) {
        mutableStateOf(false)
    }

    // Scrim + centered card. No dismiss control: the decision gates sync.
    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(Color.Black.copy(alpha = 0.6f)),
        contentAlignment = Alignment.Center,
    ) {
        BaluardCard(
            modifier = Modifier
                .fillMaxWidth()
                .padding(20.dp),
        ) {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        imageVector = Icons.Default.Info,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(24.dp),
                    )
                    Spacer(Modifier.width(10.dp))
                    Text(
                        text = t(pickTitle(conflict)),
                        style = MaterialTheme.typography.titleLarge.copy(fontWeight = FontWeight.Bold),
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                }

                Spacer(Modifier.height(12.dp))

                val text = pickBody(conflict)
                Text(
                    text = text,
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )

                val entryCount = conflict.files.count { it.kind == "entry" }
                if (entryCount > 1) {
                    Spacer(Modifier.height(6.dp))
                    Text(
                        text = t("conflict.appliesTo", entryCount),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }

                if (!conflict.crossEpoch && conflict.fields.isNotEmpty()) {
                    Spacer(Modifier.height(16.dp))
                    Text(
                        text = t("conflict.fieldsHeader"),
                        style = MaterialTheme.typography.labelMedium.copy(
                            fontWeight = FontWeight.Bold,
                        ),
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Spacer(Modifier.height(8.dp))
                    conflict.fields.forEach { field ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(vertical = 4.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Text(
                                text = field.label,
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurface,
                            )
                            if (field.sensitive) {
                                Text(
                                    text = t("conflict.sensitiveField"),
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                    }
                }

                if (conflict.files.isNotEmpty()) {
                    Spacer(Modifier.height(16.dp))
                    TextButton(
                        onClick = { showFiles = !showFiles },
                    ) {
                        Icon(
                            imageVector = if (showFiles) Icons.Default.ExpandLess else Icons.Default.ExpandMore,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp),
                        )
                        Spacer(Modifier.width(6.dp))
                        Text(
                            text = t(if (showFiles) "conflict.detailsHide" else "conflict.detailsShow"),
                            style = MaterialTheme.typography.labelMedium,
                        )
                    }
                    AnimatedVisibility(visible = showFiles) {
                        Column {
                            conflict.files.take(10).forEach { f ->
                                Column(modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
                                    Text(
                                        text = when {
                                            f.kind == "vault_file" -> friendlyVaultFileLabel(f.path)
                                            else -> f.name ?: t("conflict.unnamedEntry")
                                        },
                                        style = MaterialTheme.typography.bodyMedium,
                                        color = MaterialTheme.colorScheme.onSurface,
                                    )
                                    val sides = when {
                                        f.localDeleted -> t("conflict.deletedLocal")
                                        f.remoteDeleted -> t("conflict.deletedRemote")
                                        f.localChanged && f.remoteChanged -> t("conflict.sideBoth")
                                        f.remoteChanged -> t("conflict.sideRemote")
                                        f.localChanged -> t("conflict.sideLocal")
                                        else -> null
                                    }
                                    if (sides != null) {
                                        Text(
                                            text = sides,
                                            style = MaterialTheme.typography.labelSmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        )
                                    }
                                }
                            }
                            if (conflict.files.size > 10) {
                                Text(
                                    text = t("conflict.moreFiles", conflict.files.size - 10),
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                    }
                }

                if (queued > 1) {
                    Spacer(Modifier.height(8.dp))
                    Box(
                        modifier = Modifier
                            .clip(RoundedCornerShape(6.dp))
                            .background(MaterialTheme.colorScheme.tertiary.copy(alpha = 0.12f))
                            .padding(horizontal = 8.dp, vertical = 3.dp),
                    ) {
                        Text(
                            text = t("conflict.moreQueued", queued - 1),
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.tertiary,
                        )
                    }
                }

                error?.let {
                    Spacer(Modifier.height(8.dp))
                    Text(
                        text = t("conflict.error"),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                    )
                }

                Spacer(Modifier.height(20.dp))

                if (resolving) {
                    Box(
                        modifier = Modifier.fillMaxWidth(),
                        contentAlignment = Alignment.Center,
                    ) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(28.dp),
                            strokeWidth = 3.dp,
                        )
                    }
                } else {
                    // The unpicked side is overwritten everywhere — say it
                    // before the user commits to a button.
                    Text(
                        text = t("conflict.replacedWarning"),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Spacer(Modifier.height(12.dp))
                    BaluardPrimaryButton(
                        text = t("conflict.keepLocal"),
                        onClick = { onVerdict(ConflictVerdict.KEEP_LOCAL) },
                    )
                    Spacer(Modifier.height(8.dp))
                    BaluardOutlinedButton(
                        text = t("conflict.keepRemote"),
                        onClick = { onVerdict(ConflictVerdict.KEEP_REMOTE) },
                    )
                    if (!conflict.crossEpoch) {
                        Spacer(Modifier.height(8.dp))
                        BaluardOutlinedButton(
                            text = t("conflict.keepBoth"),
                            onClick = { onVerdict(ConflictVerdict.KEEP_BOTH) },
                        )
                    }
                    if (conflict.reason == "unknown") {
                        // The details fetch failed, but raw-blob verdicts
                        // never decrypt: the pick stays safe. Retry re-runs
                        // the fetch for fresher details.
                        Spacer(Modifier.height(8.dp))
                        TextButton(onClick = onRetry) {
                            Text(t("conflict.retry"))
                        }
                    }
                }
            }
        }
    }
}

/** Title by decision reason, friendly first. */
private fun pickTitle(c: PendingConflictDto): String = when (c.reason) {
    "delete_modify" -> "conflict.deleteModifyTitle"
    "newer_app" -> "conflict.newerAppTitle"
    "unreadable" -> "conflict.unreadableTitle"
    "unknown" -> "conflict.unknownTitle"
    else -> "conflict.title"
}

/** Body by decision reason; names stay out of quotes when unknown. */
private fun pickBody(c: PendingConflictDto): String = when (c.reason) {
    "delete_modify" ->
        if (c.name.isNullOrBlank()) t("conflict.deleteModifyBodyNoName")
        else t("conflict.deleteModifyBody", c.name)
    "newer_app" ->
        if (c.name.isNullOrBlank()) t("conflict.newerAppBodyNoName")
        else t("conflict.newerAppBody", c.name)
    "unreadable" ->
        if (c.name.isNullOrBlank()) t("conflict.unreadableBodyNoName")
        else t("conflict.unreadableBody", c.name)
    "meta_dispute" -> {
        val label = c.files.firstOrNull { it.kind == "vault_file" }
            ?.let { friendlyVaultFileLabel(it.path) }
        if (label.isNullOrBlank()) t("conflict.bodyNoName")
        else t("conflict.body", label)
    }
    "unknown" -> t("conflict.unknownBody")
    else ->
        if (c.name.isNullOrBlank()) t("conflict.bodyNoName")
        else t("conflict.body", c.name)
}

/** Friendly label for vault-managed paths; unknown paths stay generic. */
private fun friendlyVaultFileLabel(path: String): String = when {
    path == "meta/activity.enc" -> t("conflict.metaActivity")
    path.startsWith("meta/keywrap/") -> t("conflict.metaKeywrap")
    path == "meta/devices.json" -> t("conflict.metaDevices")
    else -> t("conflict.metaOther")
}
