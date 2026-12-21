package app.baluard.mobile.vault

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
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Clear
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Inbox
import androidx.compose.material.icons.filled.Timer
import androidx.compose.material.icons.filled.Restore
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Unarchive
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshotFlow
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import app.baluard.mobile.MobileCipherMeta
import app.baluard.mobile.MobileVault
import app.baluard.mobile.detail.normalizeTypeTag
import app.baluard.mobile.detail.typeLabelKey
import app.baluard.mobile.i18n.t
import app.baluard.mobile.sync.SyncPhase
import app.baluard.mobile.ui.components.BaluardSearchField
import app.baluard.mobile.ui.components.BaluardTextField
import app.baluard.mobile.ui.toast.Toast
import app.baluard.mobile.ui.components.BaluardTopBar
import app.baluard.mobile.ui.components.CipherRowCard
import app.baluard.mobile.ui.components.SyncIconButton
import app.baluard.mobile.ui.E2eTags
import app.baluard.mobile.ui.theme.BaluardTheme
import androidx.compose.ui.platform.testTag

/**
 * Generic filtered entry list behind the home hub: renders the slice for
 * [kind] (TOTP, favorites, type, folder, tag, archive, trash) with search,
 * desktop-parity display windowing (500 first, +100 per scroll page), and
 * row actions for the hidden lists (unarchive / restore).
 */
// Display window parity with desktop (VaultView.jsx): the metadata set is
// fully in memory, so pagination is a rendering courtesy — 500 rows first,
// +100 per scroll page past 85% depth. The window only grows (no clamp at
// exhaustion) so rows added by a later sync stay visible at the bottom.
private const val LIST_INITIAL_COUNT = 500
private const val LIST_PAGE_SIZE = 100

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun EntryListScreen(
    kind: EntryListKind,
    vault: MobileVault,
    listViewModel: VaultListViewModel,
    syncPhase: SyncPhase,
    pending: Boolean = false,
    onSyncClick: () -> Unit,
    onSyncNudge: () -> Unit = {},
    onCipherClick: (String) -> Unit,
    onBack: () -> Unit = {},
    revision: Int = 0,
) {
    val ciphers by listViewModel.ciphers.collectAsState()
    val totp by listViewModel.totp.collectAsState()
    val archived by listViewModel.archived.collectAsState()
    val trash by listViewModel.trash.collectAsState()
    val folders by listViewModel.folders.collectAsState()
    val query by listViewModel.query.collectAsState()
    val scope = rememberCoroutineScope()
    val listState = rememberLazyListState()
    var confirmEmptyTrash by remember { mutableStateOf(false) }
    var renameFolderName by remember { mutableStateOf<String?>(null) }
    var confirmDeleteFolder by remember { mutableStateOf(false) }
    var restoreTarget by remember { mutableStateOf<MobileCipherMeta?>(null) }

    // Display window: starts at LIST_INITIAL_COUNT, grows by LIST_PAGE_SIZE
    // while scrolling (see the constants above), and resets when the filter
    // reshapes the list, otherwise a stale window strands the viewport.
    var loaded by remember(kind) { mutableStateOf(LIST_INITIAL_COUNT) }

    LaunchedEffect(vault, kind, revision) {
        when (kind) {
            EntryListKind.Totp -> listViewModel.loadTotp(vault)
            EntryListKind.Archive -> listViewModel.loadArchived(vault)
            EntryListKind.Trash -> listViewModel.loadTrash(vault)
            else -> listViewModel.refresh(vault)
        }
    }

    // Deep-search index is built lazily on the first search; the version
    // bump recomposes the filter with content matches once it lands.
    val indexVersion by listViewModel.indexVersion.collectAsState()
    LaunchedEffect(vault, revision, query) {
        if (query.isNotBlank()) listViewModel.ensureContentIndex(vault)
    }
    val base = remember(kind, ciphers, totp, archived, trash) {
        listViewModel.listFor(kind)
    }
    val q = query.trim()
    val visible = if (q.isEmpty()) {
        base
    } else {
        base.filter {
            it.name.contains(q, ignoreCase = true) ||
                (it.username?.contains(q, ignoreCase = true) ?: false) ||
                listViewModel.contentHit(it.id, q)
        }
    }
    val shown = visible.take(loaded)

    // Extend the window when the scroll passes 85% of the rendered depth
    // (desktop parity: VaultView.jsx onListScroll).
    LaunchedEffect(listState, kind, visible.size) {
        snapshotFlow { listState.layoutInfo.visibleItemsInfo.lastOrNull()?.index ?: 0 }
            .collect { last ->
                if (visible.size > loaded && last >= (loaded * 0.85f).toInt()) {
                    loaded += LIST_PAGE_SIZE
                }
            }
    }

    // Search reshapes the list: drop back to the first window and scroll,
    // matching the desktop reset on searchQuery changes.
    LaunchedEffect(query) {
        loaded = LIST_INITIAL_COUNT
        listState.scrollToItem(0)
    }

    val title = when (kind) {
        EntryListKind.Totp -> t("home.totpRow")
        EntryListKind.Favorites -> t("home.favorites")
        is EntryListKind.Type -> t(typeLabelKey(normalizeTypeTag(kind.tag)))
        is EntryListKind.Folder -> folders.firstOrNull { it.id == kind.id }?.name
            ?: t("home.noFolder")
        EntryListKind.NoFolder -> t("home.noFolder")
        is EntryListKind.Tag -> kind.tag
        is EntryListKind.Collection -> kind.name
        EntryListKind.Archive -> t("home.archive")
        EntryListKind.Trash -> t("home.trash")
    }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            BaluardTopBar(
                title = title,
                onBack = onBack,
                actions = {
                    if (kind is EntryListKind.Folder) {
                        IconButton(onClick = {
                            renameFolderName = folders.firstOrNull { it.id == kind.id }?.name.orEmpty()
                        }) {
                            Icon(Icons.Default.Edit, contentDescription = t("folder.rename"))
                        }
                        IconButton(onClick = { confirmDeleteFolder = true }) {
                            Icon(Icons.Default.Delete, contentDescription = t("folder.delete"))
                        }
                    }
                    SyncIconButton(
                        phase = syncPhase,
                        onClick = onSyncClick,
                        pending = pending,
                        // Align with 16.dp content margin: TopAppBar adds 4.dp and SyncIconButton adds 3.dp.
                        modifier = Modifier.padding(end = 9.dp),
                    )
                },
            )
            }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding),
        ) {
            BaluardSearchField(
                value = query,
                onValueChange = { listViewModel.setQuery(it) },
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag(E2eTags.LIST_SEARCH)
                    .padding(horizontal = 16.dp, vertical = 8.dp),
            )

            if (kind == EntryListKind.Trash && visible.isNotEmpty()) {
                TextButton(
                    onClick = { confirmEmptyTrash = true },
                    modifier = Modifier
                        .align(Alignment.End)
                        .padding(horizontal = 16.dp),
                ) {
                    Icon(
                        imageVector = Icons.Default.Delete,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.error,
                        modifier = Modifier.size(16.dp),
                    )
                    Spacer(Modifier.width(6.dp))
                    Text(
                        text = t("list.emptyTrash"),
                        color = MaterialTheme.colorScheme.error,
                    )
                }
            }

            if (visible.isEmpty()) {
                // Friendly per-section empty state instead of a blank screen.
                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(32.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.Center,
                ) {
                    Icon(
                        imageVector = when (kind) {
                            EntryListKind.Trash -> Icons.Default.Delete
                            EntryListKind.Archive -> Icons.Default.Unarchive
                            EntryListKind.Totp -> Icons.Default.Timer
                            else -> Icons.Default.Inbox
                        },
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.5f),
                        modifier = Modifier.size(44.dp),
                    )
                    Spacer(Modifier.height(12.dp))
                    Text(
                        text = when (kind) {
                            EntryListKind.Archive -> t("home.emptyArchive")
                            EntryListKind.Trash -> t("home.emptyTrash")
                            EntryListKind.Totp -> t("home.emptyTotp")
                            else -> t("home.emptyGeneric")
                        },
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        textAlign = androidx.compose.ui.text.style.TextAlign.Center,
                    )
                }
                return@Column
            }

            LazyColumn(state = listState) {
                items(
                    items = shown,
                    key = { it.id },
                    contentType = { "cipher_row" },
                ) { meta ->
                    CipherRowCard(
                        meta = meta,
                        typeLabel = t(typeLabelKey(normalizeTypeTag(meta.cipherType))),
                        onClick = { onCipherClick(meta.id) },
                        faviconBytes = rememberCipherFavicon(listViewModel, vault, meta.id),
                        modifier = Modifier
                            .padding(horizontal = 16.dp, vertical = 4.dp)
                            .testTag(E2eTags.LIST_ROW)
                            .fillMaxWidth(),
                        trailing = when (kind) {
                            EntryListKind.Archive -> ({
                                IconButton(onClick = {
                                    scope.launch {
                                        if (listViewModel.unarchive(vault, meta.id)) {
                                            Toast.success(t("toast.unarchived"))
                                        } else {
                                            Toast.error(t("toast.actionFailed"))
                                        }
                                    }
                                }) {
                                    Icon(
                                        imageVector = Icons.Default.Unarchive,
                                        contentDescription = t("detail.unarchive"),
                                        tint = BaluardTheme.colors.textPrimary,
                                        modifier = Modifier.size(18.dp),
                                    )
                                }
                            })
                            EntryListKind.Trash -> ({
                                IconButton(onClick = { restoreTarget = meta }) {
                                    Icon(
                                        imageVector = Icons.Default.Restore,
                                        contentDescription = t("detail.restore"),
                                        tint = BaluardTheme.colors.textPrimary,
                                        modifier = Modifier.size(18.dp),
                                    )
                                }
                            })
                            else -> ({})
                        },
                    )
                }
                if (visible.size > LIST_INITIAL_COUNT) {
                    item(key = "showing") {
                        Text(
                            text = t("list.showing", shown.size, visible.size),
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(vertical = 12.dp),
                        )
                    }
                }
            }
        }
    }

    if (kind is EntryListKind.Folder) {
        renameFolderName?.let { draft ->
            AlertDialog(
                onDismissRequest = { renameFolderName = null },
                title = { Text(t("folder.renameTitle")) },
                text = {
                    BaluardTextField(
                        value = draft,
                        onValueChange = { renameFolderName = it },
                        label = t("edit.newFolderNameLabel"),
                        singleLine = true,
                    )
                },
                confirmButton = {
                    TextButton(
                        enabled = draft.isNotBlank(),
                        onClick = {
                            renameFolderName = null
                            scope.launch {
                                listViewModel.renameFolder(vault, kind.id, draft)
                                    .onSuccess { onSyncNudge() }
                                    .onFailure { Toast.error(t("toast.actionFailed")) }
                            }
                        },
                    ) { Text(t("common.save")) }
                },
                dismissButton = {
                    TextButton(onClick = { renameFolderName = null }) { Text(t("common.cancel")) }
                },
            )
        }
        if (confirmDeleteFolder) {
            AlertDialog(
                onDismissRequest = { confirmDeleteFolder = false },
                title = { Text(t("folder.deleteTitle")) },
                text = { Text(t("folder.deleteBody")) },
                confirmButton = {
                    TextButton(onClick = {
                        confirmDeleteFolder = false
                        scope.launch {
                            listViewModel.deleteFolder(vault, kind.id)
                                .onSuccess {
                                    onSyncNudge()
                                    onBack()
                                }
                                .onFailure { Toast.error(t("toast.actionFailed")) }
                        }
                    }) { Text(t("common.delete"), color = MaterialTheme.colorScheme.error) }
                },
                dismissButton = {
                    TextButton(onClick = { confirmDeleteFolder = false }) { Text(t("common.cancel")) }
                },
            )
        }
    }

    if (confirmEmptyTrash) {
        AlertDialog(
            onDismissRequest = { confirmEmptyTrash = false },
            title = { Text(t("list.emptyTrashTitle")) },
            text = {
                Text(
                    t(
                        if (visible.size == 1) "list.emptyTrashBodyOne" else "list.emptyTrashBody",
                        visible.size,
                    ),
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    confirmEmptyTrash = false
                    scope.launch {
                        val failed = listViewModel.emptyTrash(vault)
                        onSyncNudge()
                        if (failed == 0) {
                            Toast.success(t("toast.trashEmptied"))
                        } else {
                            Toast.error(t("toast.trashPartial", failed))
                        }
                    }
                }) {
                    Text(t("list.emptyTrash"), color = MaterialTheme.colorScheme.error)
                }
            },
            dismissButton = {
                TextButton(onClick = { confirmEmptyTrash = false }) {
                    Text(t("common.cancel"))
                }
            },
        )
    }

    restoreTarget?.let { target ->
        AlertDialog(
            onDismissRequest = { restoreTarget = null },
            title = { Text(t("list.restoreTitle")) },
            text = { Text(t("list.restoreBody", target.name)) },
            confirmButton = {
                TextButton(onClick = {
                    restoreTarget = null
                    scope.launch {
                        if (listViewModel.restore(vault, target.id)) {
                            Toast.success(t("toast.restored"))
                        } else {
                            Toast.error(t("toast.actionFailed"))
                        }
                    }
                }) {
                    Text(t("detail.restore"))
                }
            },
            dismissButton = {
                TextButton(onClick = { restoreTarget = null }) {
                    Text(t("common.cancel"))
                }
            },
        )
    }
}
