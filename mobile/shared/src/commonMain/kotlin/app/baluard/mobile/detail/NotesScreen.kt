package app.baluard.mobile.detail

import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Description
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.baluard.mobile.MobileVault
import app.baluard.mobile.i18n.t
import app.baluard.mobile.platform.UriVerdict
import app.baluard.mobile.platform.classifyUri
import app.baluard.mobile.platform.openUrl
import app.baluard.mobile.ui.components.BaluardCard
import app.baluard.mobile.ui.components.BaluardDivider
import app.baluard.mobile.ui.components.BaluardTopBar
import app.baluard.mobile.ui.components.CopiedBadge
import app.baluard.mobile.ui.components.rememberCopied
import app.baluard.mobile.ui.theme.BaluardTheme
import app.baluard.mobile.ui.theme.BaluardMono
import app.baluard.mobile.ui.toast.Toast

private enum class NotesViewMode { PARSED, CODE }

/**
 * Full-screen notes reading view (pushed from the detail screen, replacing
 * the old dialog). Parsed markdown by default, a raw code view with line
 * numbers, and everything selectable plus a header copy-all: notes are meant
 * to be copy/pasted out, so selection must never fight the UI.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun NotesScreen(
    vault: MobileVault,
    cipherId: String,
    viewModel: CipherDetailViewModel,
    onBack: () -> Unit,
) {
    LaunchedEffect(cipherId) { viewModel.load(vault, cipherId) }
    val state = viewModel.state
    val notes = state?.notes.orEmpty()
    val copied = rememberCopied()
    var mode by remember { mutableStateOf(NotesViewMode.PARSED) }
    var pendingExternalUri by remember { mutableStateOf<String?>(null) }

    val handleNoteLink: (String) -> Unit = { uri ->
        when (classifyUri(uri)) {
            UriVerdict.OpenInBrowser -> openUrl(uri)
            is UriVerdict.ConfirmExternal -> pendingExternalUri = uri
            UriVerdict.Refuse -> Unit
        }
    }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            BaluardTopBar(
                onBack = onBack,
                titleContent = {
                    Column(verticalArrangement = Arrangement.spacedBy(1.dp)) {
                        Text(
                            text = t("edit.notes").uppercase(),
                            style = MaterialTheme.typography.labelSmall.copy(
                                fontWeight = FontWeight.ExtraBold,
                                letterSpacing = 0.8.sp,
                            ),
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                        Text(
                            text = state?.name.orEmpty(),
                            style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.Bold),
                            color = MaterialTheme.colorScheme.onSurface,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                },
                actions = {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        CopiedBadge(visible = copied.visible)
                        IconButton(onClick = {
                            copied.copy(notes)
                            Toast.success(t("common.copied"))
                        }) {
                            AnimatedContent(
                                targetState = copied.visible,
                                transitionSpec = {
                                    (fadeIn(tween(150)) + scaleIn(initialScale = 0.85f, animationSpec = tween(150)))
                                        .togetherWith(fadeOut(tween(120)))
                                },
                                label = "CopyNotesIcon",
                            ) { isCopied ->
                                Icon(
                                    imageVector = if (isCopied) Icons.Default.Check else Icons.Default.ContentCopy,
                                    contentDescription = t("detail.copyNotes"),
                                    tint = if (isCopied) MaterialTheme.colorScheme.tertiary else MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                    }
                },
            )
        },
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding),
        ) {
            if (notes.isNotBlank()) {
                NotesModeBar(
                    mode = mode,
                    onModeChange = { mode = it },
                )
                BaluardDivider(alpha = 0.65f)
            }

            Box(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth(),
            ) {
                when {
                    state == null -> {
                        Box(
                            modifier = Modifier
                                .fillMaxSize()
                                .padding(24.dp),
                            contentAlignment = Alignment.Center,
                        ) {
                            val err = viewModel.error
                            if (err != null) {
                                Text(
                                    text = err.removePrefix("detail=").ifBlank { t("error.generic") },
                                    color = MaterialTheme.colorScheme.error,
                                    style = MaterialTheme.typography.bodyMedium,
                                    textAlign = TextAlign.Center,
                                )
                            } else {
                                CircularProgressIndicator(
                                    modifier = Modifier.size(28.dp),
                                    strokeWidth = 2.5.dp,
                                    color = BaluardTheme.colors.textPrimary,
                                )
                            }
                        }
                    }
                    notes.isBlank() -> {
                        EmptyNotesState()
                    }
                    else -> {
                        Column(
                            modifier = Modifier
                                .fillMaxSize()
                                .verticalScroll(rememberScrollState())
                                .padding(horizontal = 16.dp, vertical = 14.dp),
                        ) {
                            AnimatedContent(
                                targetState = mode,
                                transitionSpec = {
                                    fadeIn(animationSpec = tween(180, easing = FastOutSlowInEasing))
                                        .togetherWith(fadeOut(animationSpec = tween(120)))
                                },
                                label = "NotesViewMode",
                            ) { currentMode ->
                                if (currentMode == NotesViewMode.CODE) {
                                    CodeNotesView(notes)
                                } else {
                                    ParsedNotesCard(notes = notes, onLinkClick = handleNoteLink)
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    pendingExternalUri?.let { uri ->
        val scheme = classifyUri(uri).let {
            (it as? UriVerdict.ConfirmExternal)?.scheme ?: ""
        }
        AlertDialog(
            onDismissRequest = { pendingExternalUri = null },
            title = { Text(t("detail.openExternalTitle")) },
            text = { Text(t("detail.openExternalBody", scheme)) },
            confirmButton = {
                TextButton(onClick = {
                    pendingExternalUri = null
                    openUrl(uri)
                }) { Text(t("detail.openExternalConfirm")) }
            },
            dismissButton = {
                TextButton(onClick = { pendingExternalUri = null }) {
                    Text(t("common.cancel"))
                }
            },
        )
    }
}

@Composable
private fun NotesModeBar(
    mode: NotesViewMode,
    onModeChange: (NotesViewMode) -> Unit,
) {
    val segmentColors = SegmentedButtonDefaults.colors(
        activeContainerColor = BaluardTheme.colors.fillPrimary,
        activeContentColor = BaluardTheme.colors.onFillPrimary,
        inactiveContainerColor = MaterialTheme.colorScheme.surfaceContainer,
        inactiveContentColor = MaterialTheme.colorScheme.onSurfaceVariant,
        activeBorderColor = BaluardTheme.colors.fillPrimary,
        inactiveBorderColor = MaterialTheme.colorScheme.outline,
    )
    Surface(color = MaterialTheme.colorScheme.surface) {
        SingleChoiceSegmentedButtonRow(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 10.dp),
        ) {
            SegmentedButton(
                selected = mode == NotesViewMode.PARSED,
                onClick = { onModeChange(NotesViewMode.PARSED) },
                shape = SegmentedButtonDefaults.itemShape(index = 0, count = 2),
                colors = segmentColors,
                label = {
                    Text(
                        t("detail.notesParsed"),
                        style = MaterialTheme.typography.labelLarge.copy(fontWeight = FontWeight.Bold),
                    )
                },
            )
            SegmentedButton(
                selected = mode == NotesViewMode.CODE,
                onClick = { onModeChange(NotesViewMode.CODE) },
                shape = SegmentedButtonDefaults.itemShape(index = 1, count = 2),
                colors = segmentColors,
                label = {
                    Text(
                        t("detail.notesCode"),
                        style = MaterialTheme.typography.labelLarge.copy(fontWeight = FontWeight.Bold),
                    )
                },
            )
        }
    }
}

@Composable
private fun ParsedNotesCard(
    notes: String,
    onLinkClick: (String) -> Unit,
) {
    val readingStyle = MaterialTheme.typography.bodyMedium.copy(fontFamily = BaluardMono, lineHeight = 22.sp)
    BaluardCard(
        animateSize = false,
        contentPadding = PaddingValues(18.dp),
    ) {
        SelectionContainer {
            if (looksLikeMarkdown(notes)) {
                MarkdownText(
                    text = notes,
                    style = readingStyle,
                    onLinkClick = onLinkClick,
                )
            } else {
                Text(
                    text = notes,
                    style = readingStyle,
                    color = MaterialTheme.colorScheme.onSurface,
                )
            }
        }
    }
}

@Composable
private fun EmptyNotesState() {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(32.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        Icon(
            imageVector = Icons.Default.Description,
            contentDescription = null,
            tint = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.5f),
            modifier = Modifier.size(44.dp),
        )
        Spacer(Modifier.height(12.dp))
        Text(
            text = t("detail.notesEmpty"),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            textAlign = TextAlign.Center,
        )
    }
}

/**
 * Raw notes with gutter line numbers. The numbers live OUTSIDE the selection
 * container, so a user selection or copy never picks them up; soft wrap is
 * disabled and the code column scrolls horizontally so one logical line stays
 * one visual line and the gutter stays visible and aligned.
 */
@Composable
private fun CodeNotesView(notes: String) {
    val lines = remember(notes) {
        val split = notes.lines()
        if (split.isEmpty()) listOf(" ") else split.map { it.ifEmpty { " " } }
    }
    val digits = remember(lines.size) { lines.size.toString().length.coerceAtLeast(2) }
    val gutterWidth = remember(digits) { (digits * 9 + 4).dp }
    val codeStyle = TextStyle(
        fontFamily = BaluardMono,
        fontSize = 13.sp,
        lineHeight = 20.sp,
        color = MaterialTheme.colorScheme.onSurface,
    )
    val gutterStyle = codeStyle.copy(
        color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.72f),
        textAlign = TextAlign.End,
    )
    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .border(1.dp, MaterialTheme.colorScheme.outlineVariant, RoundedCornerShape(16.dp)),
        shape = RoundedCornerShape(16.dp),
        color = MaterialTheme.colorScheme.surfaceContainer,
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .height(IntrinsicSize.Min),
        ) {
            Column(
                modifier = Modifier
                    .background(MaterialTheme.colorScheme.surfaceContainerHigh.copy(alpha = 0.45f))
                    .padding(start = 12.dp, end = 10.dp, top = 14.dp, bottom = 14.dp)
                    .width(gutterWidth),
                horizontalAlignment = Alignment.End,
            ) {
                lines.forEachIndexed { index, _ ->
                    Text(
                        text = "${index + 1}",
                        style = gutterStyle,
                        modifier = Modifier.fillMaxWidth(),
                        softWrap = false,
                        maxLines = 1,
                    )
                }
            }
            Box(
                modifier = Modifier
                    .width(1.dp)
                    .fillMaxHeight()
                    .background(MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.65f)),
            )
            Box(
                modifier = Modifier
                    .weight(1f)
                    .horizontalScroll(rememberScrollState())
                    .padding(horizontal = 14.dp, vertical = 14.dp),
            ) {
                SelectionContainer {
                    Column {
                        lines.forEach { line ->
                            Text(
                                text = line,
                                style = codeStyle,
                                softWrap = false,
                                maxLines = 1,
                            )
                        }
                    }
                }
            }
        }
    }
}
