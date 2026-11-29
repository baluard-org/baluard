package app.baluard.mobile.detail

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.baluard.mobile.MobileVault
import app.baluard.mobile.i18n.t
import app.baluard.mobile.platform.UriVerdict
import app.baluard.mobile.platform.classifyUri
import app.baluard.mobile.platform.copyToClipboard
import app.baluard.mobile.platform.openUrl
import app.baluard.mobile.ui.components.BaluardTopBar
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
                title = state?.name ?: "",
                onBack = onBack,
                actions = {
                    IconButton(onClick = {
                        copyToClipboard(state?.notes.orEmpty())
                        Toast.success(t("common.copied"))
                    }) {
                        Icon(
                            imageVector = Icons.Default.ContentCopy,
                            contentDescription = t("detail.copyNotes"),
                        )
                    }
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
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                SegmentedButton(
                    selected = mode == NotesViewMode.PARSED,
                    onClick = { mode = NotesViewMode.PARSED },
                    shape = SegmentedButtonDefaults.itemShape(index = 0, count = 2),
                    label = { Text(t("detail.notesParsed"), style = MaterialTheme.typography.labelLarge.copy(fontWeight = FontWeight.Bold)) },
                )
                SegmentedButton(
                    selected = mode == NotesViewMode.CODE,
                    onClick = { mode = NotesViewMode.CODE },
                    shape = SegmentedButtonDefaults.itemShape(index = 1, count = 2),
                    label = { Text(t("detail.notesCode"), style = MaterialTheme.typography.labelLarge.copy(fontWeight = FontWeight.Bold)) },
                )
            }
            val notes = state?.notes.orEmpty()
            if (mode == NotesViewMode.CODE) {
                CodeNotesView(notes)
            } else if (looksLikeMarkdown(notes)) {
                SelectionContainer {
                    MarkdownText(text = notes, onLinkClick = handleNoteLink)
                }
            } else {
                SelectionContainer {
                    Text(
                        text = notes,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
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

/**
 * Raw notes with gutter line numbers. The numbers live OUTSIDE the selection
 * container, so a user selection or copy never picks them up; soft wrap is
 * disabled and the row scrolls horizontally so one logical line stays one
 * visual line and the gutter cannot drift out of alignment.
 */
@Composable
private fun CodeNotesView(notes: String) {
    val lines = remember(notes) {
        val split = notes.lines()
        if (split.isEmpty()) listOf(" ") else split.map { it.ifEmpty { " " } }
    }
    val codeStyle = TextStyle(
        fontFamily = FontFamily.Monospace,
        fontSize = 13.sp,
        lineHeight = 20.sp,
        color = MaterialTheme.colorScheme.onSurface,
    )
    val gutterStyle = codeStyle.copy(color = MaterialTheme.colorScheme.onSurfaceVariant)
    Row(modifier = Modifier.horizontalScroll(rememberScrollState())) {
        Column(modifier = Modifier.width(40.dp)) {
            lines.forEachIndexed { index, _ ->
                Text(
                    text = "${index + 1}",
                    style = gutterStyle,
                    softWrap = false,
                )
            }
        }
        Spacer(Modifier.width(8.dp))
        SelectionContainer {
            Column {
                lines.forEach { line ->
                    Text(text = line, style = codeStyle, softWrap = false)
                }
            }
        }
    }
}
