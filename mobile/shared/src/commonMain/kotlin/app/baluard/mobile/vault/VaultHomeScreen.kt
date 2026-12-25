package app.baluard.mobile.vault

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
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
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.AddCircle
import androidx.compose.material.icons.filled.Archive
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Category
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.ChevronRight
import androidx.compose.material.icons.filled.DeleteOutline
import androidx.compose.material.icons.filled.Folder
import androidx.compose.material.icons.filled.Group
import androidx.compose.material.icons.filled.HelpOutline
import androidx.compose.material.icons.filled.LocalOffer
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Password
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Star
import androidx.compose.material.icons.filled.SwapHoriz
import androidx.compose.material.icons.filled.Timer
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.IconButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.animation.core.LinearOutSlowInEasing
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.runtime.getValue
import androidx.compose.runtime.produceState
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.movableContentOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.baluard.mobile.BaluardException
import app.baluard.mobile.MobileVault
import app.baluard.mobile.data.MobileStandaloneRequestsState
import app.baluard.mobile.data.VaultRepository
import app.baluard.mobile.detail.normalizeTypeTag
import app.baluard.mobile.detail.typeLabelKey
import app.baluard.mobile.i18n.t
import app.baluard.mobile.platform.AccessibilityFill
import app.baluard.mobile.platform.AccessibilityFillConsent
import app.baluard.mobile.platform.acceptDisclosure
import app.baluard.mobile.platform.declineDisclosure
import app.baluard.mobile.platform.BaluardBrandLock
import app.baluard.mobile.platform.e2eBuild
import app.baluard.mobile.ui.components.AccessibilityDisclosureDialog
import app.baluard.mobile.ui.components.BaluardCard
import app.baluard.mobile.ui.components.BaluardOutlinedButton
import app.baluard.mobile.ui.components.BaluardPrimaryButton
import app.baluard.mobile.ui.components.BaluardTextField
import app.baluard.mobile.ui.components.CipherRowCard
import app.baluard.mobile.ui.components.SectionCard
import app.baluard.mobile.ui.components.SyncIconButton
import app.baluard.mobile.ui.theme.BaluardTheme
import app.baluard.mobile.sync.SyncPhase
import app.baluard.mobile.ui.components.BaluardDivider
import app.baluard.mobile.ui.components.BaluardSearchField
import app.baluard.mobile.ui.components.BaluardTopBar
import app.baluard.mobile.detail.cipherTypeDebugTags
import app.baluard.mobile.platform.DiscoveredVault
import app.baluard.mobile.platform.VaultRegistry
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.zIndex
import kotlinx.coroutines.flow.distinctUntilChanged
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.snapshotFlow
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.EaseOutCubic
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import app.baluard.mobile.platform.Clock

import kotlinx.coroutines.launch
import app.baluard.mobile.ui.components.cipherTypeTheme
import app.baluard.mobile.ui.toast.Toast
import app.baluard.mobile.ui.E2eTags
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.input.OffsetMapping
import androidx.compose.ui.text.input.TransformedText
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.platform.testTag

/**
 * Hub screen (Bitwarden-style): instead of a flat entry list, the home page
 * shows sectioned jump-off points — TOTP, Favorites (inline entries), Types,
 * Folders, Tags, and Hidden items (Archive/Trash) — each with live counts.
 * Search overrides the hub with flat results across active entries.
 * Sections use the app's boxed SectionCard language with branded badges.
 */
/** Search paging, desktop VaultView parity: render the first 100 matches,
 *  then append 100 more each time the viewport passes 85% scroll depth. */
private const val SEARCH_PAGE_SIZE = 100
private const val SEARCH_LOAD_DEPTH = 0.85f

@Composable
private fun HomeSearchField(
    query: String,
    onQuery: (String) -> Unit,
    focusRequester: FocusRequester,
) {
    BaluardSearchField(
        value = query,
        onValueChange = onQuery,
        modifier = Modifier
            .fillMaxWidth()
            .focusRequester(focusRequester)
            .testTag(E2eTags.LIST_SEARCH)
            .padding(horizontal = 16.dp, vertical = 16.dp),
    )
}

@Composable
private fun SupporterMilestoneBanner(
    onSupportClick: () -> Unit,
    onDismiss: () -> Unit,
) {
    BaluardCard(
        modifier = Modifier
            .fillMaxWidth()
            .padding(start = 16.dp, end = 16.dp, bottom = 12.dp),
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = t("supporter.bannerTitle"),
                    style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold),
                    color = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier.weight(1f),
                )
                androidx.compose.material3.IconButton(
                    onClick = onDismiss,
                    modifier = Modifier.size(28.dp),
                ) {
                    Icon(
                        imageVector = Icons.Default.Close,
                        contentDescription = t("supporter.bannerDismiss"),
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(16.dp),
                    )
                }
            }
            Spacer(Modifier.height(6.dp))
            Text(
                text = t("supporter.bannerBody"),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.height(12.dp))
            BaluardOutlinedButton(
                text = t("supporter.bannerCta"),
                onClick = onSupportClick,
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }
}

@Composable
private fun AccessibilityFillHomeCard(
    enabled: Boolean,
    systemOn: Boolean,
    onClick: () -> Unit,
    onDismiss: () -> Unit,
) {
    val title = when {
        !enabled -> t("home.a11yTitle")
        !systemOn -> t("home.a11yFinishTitle")
        else -> t("home.a11yTileTitle")
    }
    val body = when {
        !enabled -> t("home.a11yBody")
        !systemOn -> t("home.a11yFinishBody")
        else -> t("home.a11yTileBody")
    }
    val cta = when {
        !enabled -> t("home.a11yCta")
        !systemOn -> t("home.a11yOpenSystem")
        else -> t("common.done")
    }
    BaluardCard(
        modifier = Modifier
            .fillMaxWidth()
            .padding(start = 16.dp, end = 16.dp, bottom = 12.dp),
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold),
                    color = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier.weight(1f),
                )
                IconButton(
                    onClick = onDismiss,
                    modifier = Modifier.size(28.dp),
                ) {
                    Icon(
                        imageVector = Icons.Default.Close,
                        contentDescription = t("common.close"),
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(16.dp),
                    )
                }
            }
            Spacer(Modifier.height(6.dp))
            Text(
                text = body,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.height(12.dp))
            BaluardOutlinedButton(
                text = cta,
                onClick = onClick,
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun VaultHomeScreen(
    vault: MobileVault,
    listViewModel: VaultListViewModel,
    syncPhase: SyncPhase,
    pending: Boolean = false,
    onSyncClick: () -> Unit,
    onAddEntry: () -> Unit = {},
    onOpenGenerator: () -> Unit = {},
    onOpenSettings: () -> Unit = {},
    onLock: () -> Unit = {},
    onOpenKind: (EntryListKind) -> Unit = {},
    onOpenCategories: () -> Unit = {},
    onOpenTags: () -> Unit = {},
    onCipherClick: (String) -> Unit = {},
    /** G24 §4.9: open a merged-search hit from another vault (path, id). */
    onForeignOpen: (String, String) -> Unit = { _, _ -> },
    vaultName: String,
    vaultPath: String,
    onSwitchVault: (String) -> Unit = {},
    onDetachVault: suspend (String) -> Unit = {},
    onAddVault: () -> Unit = {},
    onCreateVault: () -> Unit = {},
    showSupporterBanner: Boolean = false,
    onSupportClick: () -> Unit = {},
    onDismissSupporterBanner: () -> Unit = {},
    revision: Int = 0,
) {
    val ciphers by listViewModel.ciphers.collectAsState()
    val folders by listViewModel.folders.collectAsState()
    val totp by listViewModel.totp.collectAsState()
    val archived by listViewModel.archived.collectAsState()
    val trash by listViewModel.trash.collectAsState()
    val query by listViewModel.query.collectAsState()
    val folderScope = rememberCoroutineScope()
    var newFolderName by remember { mutableStateOf<String?>(null) }

    val searchFocus = remember { FocusRequester() }
    // Set only by edits made inside the field itself (typing and
    // backspace), never by the clear button, programmatic queries, or a
    // retained query after back-navigation.
    var refocusPending by remember { mutableStateOf(false) }
    // One movable instance shared by the pinned-header and in-hub
    // placements: moving the same composition node between parents
    // keeps its focus target alive across the first-keystroke swap, so
    // the keyboard stays open. The lambda reads the delegated query
    // state, so values stay live inside the movable content.
    val searchField = remember {
        movableContentOf {
            HomeSearchField(
                query = query,
                onQuery = {
                    refocusPending = true
                    listViewModel.setQuery(it)
                },
                focusRequester = searchFocus,
            )
        }
    }
    // The movable move preserves the focus target but not the IME
    // input session: any placement swap kills the editor mid-typing,
    // so a swap reached through edits made in the field re-acquires
    // focus. Edits arrive here once per keystroke; only the swap edge
    // needs the refocus, the rest just consume the flag.
    val keyboard = LocalSoftwareKeyboardController.current
    var wasPlacementHub by remember { mutableStateOf(query.isEmpty()) }
    LaunchedEffect(query) {
        val hub = query.isEmpty()
        if (refocusPending) {
            if (hub != wasPlacementHub) {
                searchFocus.requestFocus()
                keyboard?.show()
            }
            refocusPending = false
        }
        wasPlacementHub = hub
    }
    val collections by listViewModel.collections.collectAsState()
    val myAsks by listViewModel.myAsks.collectAsState()

    var switchOpen by remember { mutableStateOf(false) }
    var showAsk by remember { mutableStateOf(false) }
    // G15: vault pending a detach confirmation inside the switch dialog.
    // The discovered list lives here so both dialogs share it.
    var pendingDetach by remember { mutableStateOf<DiscoveredVault?>(null) }
    var discovered by remember { mutableStateOf<List<DiscoveredVault>>(emptyList()) }
    var a11yEnabled by remember { mutableStateOf(AccessibilityFill.enabled()) }
    var a11ySystemOn by remember { mutableStateOf(AccessibilityFill.serviceEnabledInSystem()) }
    var a11yCardDismissed by remember { mutableStateOf(AccessibilityFill.cardDismissed()) }
    var showA11yDisclosure by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()

    LaunchedEffect(Unit) {
        if (!e2eBuild && AccessibilityFill.isSupported() &&
            AccessibilityFill.consent() == AccessibilityFillConsent.UNASKED
        ) {
            showA11yDisclosure = true
        }
    }
    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) {
        a11yEnabled = AccessibilityFill.enabled()
        a11ySystemOn = AccessibilityFill.serviceEnabledInSystem()
        a11yCardDismissed = AccessibilityFill.cardDismissed()
    }

    val favorites = ciphers.filter { it.favorite }

    // Type rows: raw cipherType values as stored on the metas.
    // Type rows: debug-tag form of the cipher types (matches meta.cipherType).
    val typeRows = cipherTypeDebugTags
        .map { raw -> raw to ciphers.count { it.cipherType.lowercase() == raw } }
        .filter { (_, n) -> n > 0 }
    val tagCounts = ciphers.flatMap { it.tags }
        .groupingBy { it }.eachCount()
        .entries.sortedByDescending { it.value }

    LaunchedEffectHubLoader(vault, revision, listViewModel)

    // Deep-search index: built lazily on the first search; the version bump
    // recomposes results with content matches once it lands. Declared AFTER
    // the hub loader so a revision bump refreshes (and invalidates the index)
    // before ensureContentIndex can short-circuit on the stale cache.
    val indexVersion by listViewModel.indexVersion.collectAsState()
    LaunchedEffect(vault, revision, query) {
        if (query.isNotBlank()) listViewModel.ensureContentIndex(vault)
    }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            BaluardTopBar(
                titleContent = {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Box(
                            modifier = Modifier
                                .size(28.dp)
                                .clip(RoundedCornerShape(8.dp))
                                .background(MaterialTheme.colorScheme.surfaceContainer)
                                .border(
                                    width = 1.dp,
                                    color = MaterialTheme.colorScheme.primary.copy(alpha = 0.5f),
                                    shape = RoundedCornerShape(8.dp),
                                ),
                            contentAlignment = Alignment.Center,
                        ) {
                            BaluardBrandLock(modifier = Modifier.size(18.dp))
                        }
                        Spacer(Modifier.width(10.dp))
                        Text(
                            text = t("vault.title"),
                            style = MaterialTheme.typography.titleLarge.copy(
                                fontWeight = FontWeight.Bold,
                                letterSpacing = (-0.3).sp,
                            ),
                        )
                    }
                },
                actions = {
                    SyncIconButton(
                        phase = syncPhase,
                        onClick = onSyncClick,
                        pending = pending,
                    )
                    TopBarActionIcon(Icons.Default.Password, t("generator.title"), onOpenGenerator)
                    TopBarActionIcon(
                    Icons.Default.Add, t("vault.addEntry"), onAddEntry,
                    highlight = true,
                    modifier = Modifier.testTag(E2eTags.LIST_ADD),
                )
                    TopBarActionIcon(
                        Icons.Default.Settings, t("settings.title"), onOpenSettings,
                        modifier = Modifier.testTag(E2eTags.HOME_SETTINGS),
                    )
                    TopBarActionIcon(
                        Icons.Default.Lock, t("vault.lockVault"), onLock,
                        modifier = Modifier
                            .testTag(E2eTags.LIST_LOCK)
                            // Align with 16.dp content margin: TopAppBar adds 4.dp and TopBarActionIcon adds 3.dp.
                            .padding(end = 9.dp),
                    )
                },
            )
        },
    ) { padding ->
        val hubScroll = rememberScrollState()
        // A new or cleared query restarts the scroll at the top: results
        // shrink and grow, and a stale deep offset parks the hub mid-list.
        // Lives outside the search gate so clearing resets too.
        LaunchedEffect(query.trim()) { hubScroll.scrollTo(0) }
        // Soft edge under the pinned search: scrolled content hard-crops at
        // the field's border, so a background veil plus a hairline shadow
        // ease the cut in once the list leaves the top. The scroll value is
        // read inside snapshotFlow, never in composition.
        var hubScrolled by remember { mutableStateOf(false) }
        LaunchedEffect(hubScroll) {
            snapshotFlow { hubScroll.value > 4 }
                .distinctUntilChanged()
                .collect { hubScrolled = it }
        }
        val searchEdgeAlpha by animateFloatAsState(
            targetValue = if (hubScrolled) 1f else 0f,
            animationSpec = tween(durationMillis = 350, easing = LinearOutSlowInEasing),
            label = "searchEdgeShadow",
        )
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding),
        ) {
            // Vault switch bar (desktop VaultSwitcher parity): shows the
            // vault being viewed; tap to list and switch.
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    // Distinct vault-context strip: the detail-panel tone —
                    // visibly lighter than both the surface header and the
                    // page background (the 10% lime wash went muddy on dark).
                    .background(MaterialTheme.colorScheme.surfaceContainerHigh)
                    .clickable { switchOpen = true }
                    .padding(horizontal = 16.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Icon(
                    imageVector = Icons.Default.Folder,
                    contentDescription = null,
                    tint = BaluardTheme.colors.textPrimary,
                    modifier = Modifier.size(16.dp),
                )
                Spacer(Modifier.width(8.dp))
                Text(
                    text = "$vaultName (${ciphers.size})",
                    style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold),
                    color = BaluardTheme.colors.textPrimary,
                    modifier = Modifier.weight(1f),
                )
                Icon(
                    imageVector = Icons.Default.SwapHoriz,
                    contentDescription = t("home.switchVault"),
                    tint = BaluardTheme.colors.textPrimary,
                    modifier = Modifier.size(16.dp),
                )
            }

            // Pinned search only while a query is active: results then
            // scroll beneath the field (see the soft edge below). With an
            // empty query the field lives inside the scroll column and
            // scrolls away like the rest of the hub. zIndex lifts the box
            // over the scroll sibling so the edge drawn below its bounds
            // paints on top of scrolled rows.
            if (query.isNotEmpty()) {
                val searchBg = MaterialTheme.colorScheme.background
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .zIndex(1f)
                        .drawBehind {
                            if (searchEdgeAlpha > 0f) {
                                val borderY = size.height - 16.dp.toPx()
                                val fade = 18.dp.toPx()
                                drawRect(
                                    brush = Brush.verticalGradient(
                                        0f to searchBg.copy(alpha = searchEdgeAlpha),
                                        1f to searchBg.copy(alpha = 0f),
                                        startY = borderY,
                                        endY = borderY + fade,
                                    ),
                                    topLeft = Offset(0f, borderY),
                                    size = Size(size.width, fade),
                                )
                                drawRect(
                                    brush = Brush.verticalGradient(
                                        0f to Color.Black.copy(alpha = 0.18f * searchEdgeAlpha),
                                        1f to Color.Black.copy(alpha = 0f),
                                        startY = borderY,
                                        endY = borderY + fade / 2,
                                    ),
                                    topLeft = Offset(0f, borderY),
                                    size = Size(size.width, fade / 2),
                                )
                            }
                        },
                ) {
                    searchField()
                }
            }

            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .verticalScroll(hubScroll),
            ) {
            if (query.isEmpty()) {
                searchField()
                if (showSupporterBanner) {
                    SupporterMilestoneBanner(
                        onSupportClick = onSupportClick,
                        onDismiss = onDismissSupporterBanner,
                    )
                }
                if (AccessibilityFill.isSupported() && !a11yCardDismissed) {
                    AccessibilityFillHomeCard(
                        enabled = a11yEnabled,
                        systemOn = a11ySystemOn,
                        onClick = {
                            when {
                                !a11yEnabled -> showA11yDisclosure = true
                                !a11ySystemOn -> AccessibilityFill.openSystemA11ySettings()
                                else -> {
                                    AccessibilityFill.setCardDismissed(true)
                                    a11yCardDismissed = true
                                }
                            }
                        },
                        onDismiss = {
                            AccessibilityFill.setCardDismissed(true)
                            a11yCardDismissed = true
                        },
                    )
                }
            }
            if (switchOpen) {
                LaunchedEffect(Unit) {
                    discovered = VaultRegistry.listVaults()
                }
                androidx.compose.material3.AlertDialog(
                    onDismissRequest = { switchOpen = false },
                    title = { Text(t("home.vaults")) },
                    text = {
                        Column {
                            if (discovered.isEmpty()) {
                                Text(
                                    text = t("home.noneYet"),
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            discovered.forEach { v ->
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clickable {
                                            switchOpen = false
                                            if (v.path != vaultPath) onSwitchVault(v.path)
                                        }
                                        .padding(vertical = 10.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Icon(
                                        imageVector = Icons.Default.Folder,
                                        contentDescription = null,
                                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                        modifier = Modifier.size(18.dp),
                                    )
                                    Spacer(Modifier.width(12.dp))
                                    Text(
                                        text = v.name,
                                        style = MaterialTheme.typography.bodyMedium,
                                        color = MaterialTheme.colorScheme.onSurface,
                                        modifier = Modifier.weight(1f),
                                    )
                                    if (v.path == vaultPath) {
                                        Icon(
                                            imageVector = Icons.Default.Check,
                                            contentDescription = t("sync.synced"),
                                            tint = MaterialTheme.colorScheme.tertiary,
                                            modifier = Modifier.size(18.dp),
                                        )
                                    } else {
                                        // G15: detach = drop from the list
                                        // without deleting anything.
                                        androidx.compose.material3.IconButton(onClick = {
                                            pendingDetach = v
                                        }) {
                                            Icon(
                                                imageVector = Icons.Default.Close,
                                                contentDescription = t("home.detach"),
                                                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                                modifier = Modifier.size(18.dp),
                                            )
                                        }
                                    }
                                }
                            }
                            HorizontalDivider(
                                modifier = Modifier.padding(vertical = 6.dp),
                                color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.4f),
                            )
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clickable {
                                        switchOpen = false
                                        onCreateVault()
                                    }
                                    .padding(vertical = 10.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Icon(
                                    imageVector = Icons.Default.AddCircle,
                                    contentDescription = null,
                                    tint = BaluardTheme.colors.textPrimary,
                                    modifier = Modifier.size(18.dp),
                                )
                                Spacer(Modifier.width(12.dp))
                                Text(
                                    text = t("onboarding.createVault"),
                                    style = MaterialTheme.typography.bodyMedium.copy(fontWeight = FontWeight.SemiBold),
                                    color = BaluardTheme.colors.textPrimary,
                                )
                            }
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clickable {
                                        switchOpen = false
                                        onAddVault()
                                    }
                                    .padding(vertical = 10.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Icon(
                                    imageVector = Icons.Default.Add,
                                    contentDescription = null,
                                    tint = BaluardTheme.colors.textPrimary,
                                    modifier = Modifier.size(18.dp),
                                )
                                Spacer(Modifier.width(12.dp))
                                Text(
                                    text = t("home.addVault"),
                                    style = MaterialTheme.typography.bodyMedium.copy(fontWeight = FontWeight.SemiBold),
                                    color = BaluardTheme.colors.textPrimary,
                                )
                            }
                        }
                    },
                    confirmButton = {
                        androidx.compose.material3.TextButton(onClick = { switchOpen = false }) {
                            Text(t("common.cancel"))
                        }
                    },
                )
            }

            // G15 detach confirmation: plain language about what happens
            // (dropped from the list, files stay on the device).
            pendingDetach?.let { target ->
                androidx.compose.material3.AlertDialog(
                    onDismissRequest = { pendingDetach = null },
                    title = { Text(t("home.detachTitle", target.name)) },
                    text = { Text(t("home.detachDesc")) },
                    confirmButton = {
                        androidx.compose.material3.TextButton(onClick = {
                            scope.launch {
                                onDetachVault(target.path)
                                pendingDetach = null
                                discovered = VaultRegistry.listVaults()
                            }
                        }) {
                            Text(
                                t("home.detach"),
                                color = MaterialTheme.colorScheme.error,
                            )
                        }
                    },
                    dismissButton = {
                        androidx.compose.material3.TextButton(onClick = { pendingDetach = null }) {
                            Text(t("common.cancel"))
                        }
                    },
                )
            }

            if (query.isNotBlank()) {
                val results = listViewModel.filtered(ciphers)

                // A new query resets the window (trimmed, so trailing-space
                // edits keep it). The scroll read lives in a snapshotFlow
                // collector, NOT an effect key: a key read subscribes this
                // composition to every scroll pixel and re-runs filtered()
                // per frame on large vaults.
                var searchLimit by remember(query.trim()) { mutableIntStateOf(SEARCH_PAGE_SIZE) }
                val resultsSize by rememberUpdatedState(results.size)
                LaunchedEffect(query.trim()) {
                    snapshotFlow { hubScroll.value to hubScroll.maxValue }
                        .collect { (value, max) ->
                            if (max > 0 &&
                                value >= max * SEARCH_LOAD_DEPTH &&
                                searchLimit < resultsSize
                            ) {
                                searchLimit += SEARCH_PAGE_SIZE
                            }
                        }
                }
                val visibleResults =
                    if (searchLimit < results.size) results.take(searchLimit) else results
                if (results.isEmpty()) {
                    // Centered empty state (same language as the section
                    // empty states): icon + title + hint.
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 16.dp, vertical = 48.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                    ) {
                        Box(
                            modifier = Modifier
                                .size(56.dp)
                                .clip(RoundedCornerShape(16.dp))
                                .background(MaterialTheme.colorScheme.surfaceContainer),
                            contentAlignment = Alignment.Center,
                        ) {
                            Icon(
                                imageVector = Icons.Default.Search,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.5f),
                                modifier = Modifier.size(24.dp),
                            )
                        }
                        Spacer(Modifier.height(12.dp))
                        Text(
                            text = t("vault.empty"),
                            style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.Bold),
                            color = MaterialTheme.colorScheme.onSurface,
                        )
                        Spacer(Modifier.height(4.dp))
                        Text(
                            text = t("vault.noMatch"),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                } else {
                    visibleResults.forEach { meta ->
                        CipherRowCard(
                            meta = meta,
                            typeLabel = t(typeLabelKey(normalizeTypeTag(meta.cipherType))),
                            onClick = { onCipherClick(meta.id) },
                            faviconBytes = rememberCipherFavicon(listViewModel, vault, meta.id),
                            modifier = Modifier
                                .padding(horizontal = 16.dp, vertical = 4.dp)
                                .fillMaxWidth(),
                        )
                    }
                    if (searchLimit < results.size) {
                        Text(
                            text = t("search.showing", searchLimit, results.size),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(top = 8.dp),
                            textAlign = androidx.compose.ui.text.style.TextAlign.Center,
                        )
                    }
                    Spacer(Modifier.height(14.dp))
                }

                // ── Merged search (G24 §4.9): other unlocked
                // merge-eligible vaults, badged per origin. A tap switches
                // to the owning vault and opens the entry.
                val foreign by produceState(
                    initialValue = emptyList<ForeignHits>(),
                    query,
                    revision,
                ) {
                    value = listViewModel.foreignSearch
                        ?.invoke(query, vaultPath)
                        ?.map { hits ->
                            val filtered = listViewModel.filterForeign(hits, query)
                            ForeignHits(hits.vaultPath, hits.vaultName, filtered)
                        }
                        ?.filter { it.ciphers.isNotEmpty() }
                        ?: emptyList()
                }
                foreign.forEach { hits ->
                    HomeSectionHeader(t("home.fromVault", hits.vaultName), hits.ciphers.size)
                    val foreignRows = hits.ciphers
                    foreignRows.forEachIndexed { i, meta ->
                        CipherRowCard(
                            meta = meta,
                            typeLabel = t(typeLabelKey(normalizeTypeTag(meta.cipherType))),
                            onClick = { onForeignOpen(hits.vaultPath, meta.id) },
                            modifier = Modifier
                                .padding(
                                    start = 16.dp,
                                    end = 16.dp,
                                    top = if (i == 0) 0.dp else 4.dp,
                                    bottom = if (i == foreignRows.lastIndex) 0.dp else 4.dp,
                                )
                                .fillMaxWidth(),
                        )
                    }
                    Spacer(Modifier.height(14.dp))
                }
                return@Column
            }

            // ── Standalone ephemeral access approvals (ADR 0119) ──
            StandaloneApprovalsCard(vault = vault, revision = revision)

            // ── TOTP ──
            SectionCard(
                title = "${t("home.totp")} (${totp.size})",
                modifier = Modifier.padding(horizontal = 16.dp),
                contentPadding = PaddingValues(vertical = 4.dp),
            ) {
                SectionLinkRow(
                    label = t("home.totpRow"),
                    count = totp.size,
                    icon = Icons.Default.Timer,
                    iconColor = MaterialTheme.colorScheme.primary,
                    onClick = { onOpenKind(EntryListKind.Totp) },
                )
            }

            Spacer(Modifier.height(14.dp))

            // ── Favorites (entries inline, capped) ──
            HomeSectionHeader(t("home.favorites"), favorites.size, trailing = {
                if (favorites.size > 3) {
                    Text(
                        text = t("home.viewAll"),
                        style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.Bold),
                        color = BaluardTheme.colors.textPrimary,
                        modifier = Modifier
                            .clip(RoundedCornerShape(8.dp))
                            .clickable { onOpenKind(EntryListKind.Favorites) }
                            .padding(horizontal = 8.dp, vertical = 6.dp),
                    )
                }
            })
            if (favorites.isEmpty()) {
                HubEmptyCard(Icons.Default.Star)
            }
            val favRows = favorites.take(3)
            favRows.forEachIndexed { i, meta ->
                CipherRowCard(
                    meta = meta,
                    typeLabel = t(typeLabelKey(normalizeTypeTag(meta.cipherType))),
                    onClick = { onCipherClick(meta.id) },
                    faviconBytes = rememberCipherFavicon(listViewModel, vault, meta.id),
                    modifier = Modifier
                        .padding(
                            start = 16.dp,
                            end = 16.dp,
                            // First card hugs the header at SectionCard's
                            // 8dp title-to-edge; last card hands off to the
                            // section spacer; the rest keep the 8dp row
                            // rhythm (4 + 4).
                            top = if (i == 0) 0.dp else 4.dp,
                            bottom = if (i == favRows.lastIndex) 0.dp else 4.dp,
                        )
                        .fillMaxWidth(),
                )
            }

            Spacer(Modifier.height(14.dp))

            // ── Categories ──
            if (typeRows.isEmpty()) {
                HubEmptyCard(Icons.Default.Category)
            } else {
                val primaryRows = homeCategoryRows(typeRows)
                SectionCard(
                    title = "${t("home.types")} (${typeRows.size})",
                    modifier = Modifier.padding(horizontal = 16.dp),
                    trailing = {
                        Text(
                            text = t("home.viewAll"),
                            style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.Bold),
                            color = BaluardTheme.colors.textPrimary,
                            modifier = Modifier
                                .clip(RoundedCornerShape(8.dp))
                                .clickable { onOpenCategories() }
                                .padding(horizontal = 8.dp, vertical = 6.dp),
                        )
                    },
                    contentPadding = PaddingValues(vertical = 4.dp),
                ) {
                    primaryRows.forEachIndexed { i, (raw, count) ->
                        val (icon, color) = cipherTypeTheme(raw)
                        SectionLinkRow(
                            label = t(typeLabelKey(normalizeTypeTag(raw))),
                            count = count,
                            icon = icon,
                            iconColor = color,
                            onClick = { onOpenKind(EntryListKind.Type(raw)) },
                        )
                        if (i != primaryRows.size - 1) {
                            BaluardDivider(
                                modifier = Modifier.padding(start = 58.dp, end = 14.dp),
                                thickness = 0.7.dp,
                                alpha = 0.35f,
                            )
                        }
                    }
                }
            }

            Spacer(Modifier.height(14.dp))

            // ── Folders ──
            newFolderName?.let { draft ->
                NewFolderDialog(
                    name = draft,
                    onNameChange = { newFolderName = it },
                    onConfirm = {
                        newFolderName = null
                        folderScope.launch {
                            listViewModel.createFolder(vault, draft)
                                .onFailure { Toast.error(t("toast.actionFailed")) }
                        }
                    },
                    onDismiss = { newFolderName = null },
                )
            }
            if (folders.isEmpty()) {
                HubEmptyCard(Icons.Default.Folder)
                TextButton(
                    onClick = { newFolderName = "" },
                    modifier = Modifier.padding(horizontal = 12.dp),
                ) { Text(t("edit.newFolder")) }
            } else {
                SectionCard(
                    title = "${t("home.folders")} (${folders.size})",
                    modifier = Modifier.padding(horizontal = 16.dp),
                    contentPadding = PaddingValues(vertical = 4.dp),
                    trailing = {
                        IconButton(onClick = { newFolderName = "" }) {
                            Icon(Icons.Default.Add, contentDescription = t("edit.newFolder"))
                        }
                    },
                ) {
                    val sorted = folders.sortedBy { it.name.lowercase() }
                    sorted.forEach { folder ->
                        val count = ciphers.count { it.folderId == folder.id }
                        SectionLinkRow(
                            label = folder.name,
                            count = count,
                            icon = Icons.Default.Folder,
                            iconColor = BaluardTheme.colors.textPrimary,
                            onClick = { onOpenKind(EntryListKind.Folder(folder.id)) },
                        )
                        BaluardDivider(
                            modifier = Modifier.padding(start = 58.dp, end = 14.dp),
                            thickness = 0.7.dp,
                            alpha = 0.35f,
                        )
                    }
                    SectionLinkRow(
                        label = t("home.noFolder"),
                        count = ciphers.count { it.folderId == null },
                        icon = Icons.Default.Folder,
                        iconColor = BaluardTheme.colors.textPrimary,
                        onClick = { onOpenKind(EntryListKind.NoFolder) },
                    )
                }
            }

            Spacer(Modifier.height(14.dp))

            // ── Shared collections (§4.8-6) ── members see the rows they
            // can open; managing devices see everything. The section always
            // renders: a fresh member holds zero grants and needs the ask
            // row to request access (review F2) — hiding it on empty would
            // deadlock the JIT flow.
            SectionCard(
                title = "${t("home.shared")} (${collections.size})",
                modifier = Modifier.padding(horizontal = 16.dp),
                contentPadding = PaddingValues(vertical = 4.dp),
            ) {
                val sorted = collections.sortedBy { it.name.lowercase() }
                sorted.forEachIndexed { index, col ->
                    val count = ciphers.count { it.collectionId == col.id }
                    SectionLinkRow(
                        label = col.name,
                        count = count,
                        icon = Icons.Default.Group,
                        iconColor = MaterialTheme.colorScheme.tertiary,
                        onClick = { onOpenKind(EntryListKind.Collection(col.id, col.name)) },
                    )
                    if (index < sorted.size - 1) {
                        BaluardDivider(
                            modifier = Modifier.padding(start = 58.dp, end = 14.dp),
                            thickness = 0.7.dp,
                            alpha = 0.35f,
                        )
                    }
                }
                if (sorted.isNotEmpty()) {
                    BaluardDivider(
                        modifier = Modifier.padding(start = 58.dp, end = 14.dp),
                        thickness = 0.7.dp,
                        alpha = 0.35f,
                    )
                }
                SectionLinkRow(
                    label = t("shared.askForAccess"),
                    count = myAsks.size,
                    icon = Icons.Default.HelpOutline,
                    iconColor = MaterialTheme.colorScheme.primary,
                    onClick = { showAsk = true },
                )
            }
            Spacer(Modifier.height(14.dp))

            // ── Tags ── (single row: opens the tag list, like TOTP)
            SectionCard(
                title = "${t("home.tags")} (${tagCounts.size})",
                modifier = Modifier.padding(horizontal = 16.dp),
                contentPadding = PaddingValues(vertical = 4.dp),
            ) {
                SectionLinkRow(
                    label = t("home.allTags"),
                    count = tagCounts.size,
                    icon = Icons.Default.LocalOffer,
                    iconColor = BaluardTheme.colors.textPrimary,
                    onClick = onOpenTags,
                )
            }

            Spacer(Modifier.height(14.dp))

            // ── Hidden items ──
            SectionCard(
                title = "${t("home.hidden")} (${archived.size + trash.size})",
                modifier = Modifier.padding(horizontal = 16.dp),
                contentPadding = PaddingValues(vertical = 4.dp),
            ) {
                SectionLinkRow(
                    label = t("home.archive"),
                    count = archived.size,
                    icon = Icons.Default.Archive,
                    iconColor = BaluardTheme.colors.onWarning,
                    onClick = { onOpenKind(EntryListKind.Archive) },
                )
                BaluardDivider(
                    modifier = Modifier.padding(start = 58.dp, end = 14.dp),
                    thickness = 0.7.dp,
                    alpha = 0.35f,
                )
                SectionLinkRow(
                    label = t("home.trash"),
                    count = trash.size,
                    icon = Icons.Default.DeleteOutline,
                    iconColor = MaterialTheme.colorScheme.error,
                    onClick = { onOpenKind(EntryListKind.Trash) },
                )
            }

            Spacer(Modifier.height(24.dp))
            }
        }
    }

    if (showAsk) {
        AskAccessDialog(
            vault = vault,
            listViewModel = listViewModel,
            onDismiss = { showAsk = false },
        )
    }

    if (showA11yDisclosure) {
        AccessibilityDisclosureDialog(
            onAgree = {
                AccessibilityFill.acceptDisclosure()
                a11yEnabled = true
                a11yCardDismissed = false
                val systemOn = AccessibilityFill.serviceEnabledInSystem()
                a11ySystemOn = systemOn
                showA11yDisclosure = false
                if (!systemOn) AccessibilityFill.openSystemA11ySettings()
            },
            onDecline = {
                AccessibilityFill.declineDisclosure()
                a11yEnabled = false
                showA11yDisclosure = false
            },
        )
    }
}

/** Tap-through row inside a SectionCard: branded icon badge + label + count pill + chevron. */
@Composable
private fun SectionLinkRow(
    label: String,
    count: Int,
    icon: ImageVector,
    iconColor: Color,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    Row(
        modifier = modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .padding(horizontal = 14.dp, vertical = 11.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        // Leading rounded icon badge (32x32dp)
        Box(
            modifier = Modifier
                .size(32.dp)
                .clip(RoundedCornerShape(8.dp))
                .background(iconColor.copy(alpha = 0.14f))
                .border(
                    width = 1.dp,
                    color = iconColor.copy(alpha = 0.30f),
                    shape = RoundedCornerShape(8.dp),
                ),
            contentAlignment = Alignment.Center,
        ) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = iconColor,
                modifier = Modifier.size(16.dp),
            )
        }

        Spacer(Modifier.width(12.dp))

        Text(
            text = label,
            style = MaterialTheme.typography.bodyMedium.copy(fontWeight = FontWeight.Medium),
            color = MaterialTheme.colorScheme.onSurface,
            modifier = Modifier.weight(1f),
        )

        // Count pill badge matching Baluard badge tokens
        Box(
            modifier = Modifier
                .clip(RoundedCornerShape(6.dp))
                .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f))
                .border(
                    width = 0.5.dp,
                    color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.4f),
                    shape = RoundedCornerShape(6.dp),
                )
                .padding(horizontal = 8.dp, vertical = 2.dp),
            contentAlignment = Alignment.Center,
        ) {
            Text(
                text = count.toString(),
                style = MaterialTheme.typography.labelSmall.copy(
                    fontWeight = FontWeight.Bold,
                    fontSize = 11.sp,
                ),
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }

        Spacer(Modifier.width(8.dp))

        Icon(
            imageVector = Icons.Default.ChevronRight,
            contentDescription = null,
            tint = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.4f),
            modifier = Modifier.size(16.dp),
        )
    }
}

@Composable
private fun TopBarActionIcon(
    icon: ImageVector,
    contentDescription: String,
    onClick: () -> Unit,
    highlight: Boolean = false,
    modifier: Modifier = Modifier,
) {
    Box(
        modifier = modifier
            .padding(horizontal = 3.dp)
            .size(36.dp)
            .clip(RoundedCornerShape(10.dp))
            .background(
                if (highlight) MaterialTheme.colorScheme.primary.copy(alpha = 0.15f)
                else MaterialTheme.colorScheme.surfaceContainer,
            )
            .border(
                width = 1.dp,
                color = if (highlight) MaterialTheme.colorScheme.primary.copy(alpha = 0.5f)
                else MaterialTheme.colorScheme.outlineVariant,
                shape = RoundedCornerShape(10.dp),
            )
            .clickable(onClick = onClick),
        contentAlignment = Alignment.Center,
    ) {
        Icon(
            imageVector = icon,
            contentDescription = contentDescription,
            tint = if (highlight) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.size(18.dp),
        )
    }
}

@Composable
private fun HomeSectionHeader(label: String, count: Int, trailing: (@Composable () -> Unit)? = null) {
    // Geometry mirrors SectionCard's title exactly (start 16 + 4 outdent,
    // end 16, title bottom 8, labelSmall ExtraBold + 1sp tracking) so
    // raw-header sections read identically to boxed ones; vertical rhythm
    // comes from the section Spacers, never from the header itself.
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(start = 20.dp, end = 16.dp, bottom = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            text = "${label.uppercase()} ($count)",
            style = MaterialTheme.typography.labelSmall.copy(
                fontWeight = FontWeight.ExtraBold,
                letterSpacing = 1.sp,
            ),
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.weight(1f),
        )
        trailing?.invoke()
    }
}

@Composable
private fun HubEmptyText(text: String) {
    Text(
        text = text,
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = Modifier.padding(horizontal = 14.dp, vertical = 12.dp),
    )
}

/** Empty-section card: muted icon badge + "Nothing here yet." Reuses the
 * Favorites empty state so an empty hub section never renders a bare
 * outline. */
@Composable
private fun NewFolderDialog(
    name: String,
    onNameChange: (String) -> Unit,
    onConfirm: () -> Unit,
    onDismiss: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(t("edit.newFolderTitle")) },
        text = {
            BaluardTextField(
                value = name,
                onValueChange = onNameChange,
                label = t("edit.newFolderNameLabel"),
                singleLine = true,
            )
        },
        confirmButton = {
            TextButton(enabled = name.isNotBlank(), onClick = onConfirm) { Text(t("edit.newFolderCreate")) }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text(t("common.cancel")) } },
    )
}

@Composable
private fun HubEmptyCard(icon: ImageVector) {
    SectionCard(
        title = "",
        modifier = Modifier.padding(horizontal = 16.dp),
        contentPadding = PaddingValues(14.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(
                modifier = Modifier
                    .size(32.dp)
                    .clip(RoundedCornerShape(8.dp))
                    .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.4f)),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    imageVector = icon,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.5f),
                    modifier = Modifier.size(16.dp),
                )
            }
            Spacer(Modifier.width(12.dp))
            Text(
                text = t("home.noneYet"),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

/** Hub-wide data loader: all five sets feed the counts and cards. */
@Composable
private fun LaunchedEffectHubLoader(vault: MobileVault, revision: Int, vm: VaultListViewModel) {
    androidx.compose.runtime.LaunchedEffect(vault, revision) { vm.refresh(vault) }
}

// Home shows up to 4 primary categories; sshkey and secondary types live in CategoryListScreen.
internal fun homeCategoryRows(typeRows: List<Pair<String, Int>>): List<Pair<String, Int>> =
    typeRows.filterNot { it.first == "sshkey" }.take(4)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun CategoryListScreen(
    listViewModel: VaultListViewModel,
    onCategory: (String) -> Unit = {},
    onBack: () -> Unit = {},
) {
    val ciphers by listViewModel.ciphers.collectAsState()
    val rows = cipherTypeDebugTags.map { raw ->
        raw to ciphers.count { it.cipherType.lowercase() == raw }
    }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            BaluardTopBar(
                title = t("home.types"),
                onBack = onBack,
            )
        },
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState()),
        ) {
            SectionCard(
                title = t("home.types"),
                modifier = Modifier.padding(start = 16.dp, top = 10.dp, end = 16.dp),
                contentPadding = PaddingValues(vertical = 4.dp),
            ) {
                rows.forEachIndexed { index, (raw, count) ->
                    val (icon, color) = cipherTypeTheme(raw)
                    SectionLinkRow(
                        label = t(typeLabelKey(normalizeTypeTag(raw))),
                        count = count,
                        icon = icon,
                        iconColor = color,
                        onClick = { onCategory(raw) },
                    )
                    if (index < rows.size - 1) {
                        BaluardDivider(
                            modifier = Modifier.padding(start = 58.dp, end = 14.dp),
                            thickness = 0.7.dp,
                            alpha = 0.35f,
                        )
                    }
                }
            }
        }
    }
}

/** Tag list screen: all tags sorted by entry count, descending. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun TagListScreen(
    listViewModel: VaultListViewModel,
    onTag: (String) -> Unit = {},
    onBack: () -> Unit = {},
) {
    val ciphers by listViewModel.ciphers.collectAsState()
    val counts = ciphers.flatMap { it.tags }
        .groupingBy { it }.eachCount()
        .entries.sortedByDescending { it.value }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            BaluardTopBar(
                title = t("home.tags"),
                onBack = onBack,
            )
        },
    ) { padding ->
        if (counts.isEmpty()) {
            HubEmptyText(t("home.noneYet"))
            return@Scaffold
        }
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState()),
        ) {
            SectionCard(
                title = t("home.tags"),
                modifier = Modifier.padding(horizontal = 16.dp),
                contentPadding = PaddingValues(vertical = 4.dp),
            ) {
                counts.forEachIndexed { index, (tag, count) ->
                    SectionLinkRow(
                        label = tag,
                        count = count,
                        icon = Icons.Default.LocalOffer,
                        iconColor = BaluardTheme.colors.textPrimary,
                        onClick = { onTag(tag) },
                    )
                    if (index < counts.size - 1) {
                        BaluardDivider(
                            modifier = Modifier.padding(start = 58.dp, end = 14.dp),
                            thickness = 0.7.dp,
                            alpha = 0.35f,
                        )
                    }
                }
            }
        }
    }
}

/**
 * Ask-for-access dialog (§4.8-6, member side of request-access JIT):
 * pick a collection from the admin-curated catalog or paste its id,
 * choose read/write, add an optional note, submit. Pending asks list
 * below with withdraw. The daemon is the validator — the dialog only
 * requires a non-empty id.
 */
@Composable
private fun AskAccessDialog(
    vault: MobileVault,
    listViewModel: VaultListViewModel,
    onDismiss: () -> Unit,
) {
    val repo = remember { app.baluard.mobile.data.VaultRepository() }
    val scope = rememberCoroutineScope()
    val myAsks by listViewModel.myAsks.collectAsState()

    var catalog by remember { mutableStateOf<List<app.baluard.mobile.data.MobileCatalogEntry>>(emptyList()) }
    var pickedId by remember { mutableStateOf("") }
    var pickedName by remember { mutableStateOf("") }
    var access by remember { mutableStateOf("read") }
    var note by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }

    LaunchedEffect(vault) {
        catalog = runCatching { repo.listCatalog(vault) }.getOrDefault(emptyList())
    }

    fun submit() {
        if (pickedId.isBlank() || busy) return
        busy = true
        scope.launch {
            val payload = buildString {
                append("{\"collection_id\":\"").append(pickedId.trim()).append('"')
                append(",\"access\":\"").append(access).append('"')
                if (note.isNotBlank()) {
                    append(",\"note\":\"")
                    // Valid JSON needs control characters escaped too —
                    // the note field is multi-line (review F1). The daemon
                    // still refuses newline notes with its own message.
                    append(
                        note.trim()
                            .replace("\\", "\\\\")
                            .replace("\"", "\\\"")
                            .replace("\n", "\\n")
                            .replace("\r", "\\r")
                            .replace("\t", "\\t"),
                    )
                    append('"')
                }
                append("}")
            }
            runCatching { repo.collectionRequestAccess(vault, payload) }
                .onSuccess {
                    Toast.success(t("shared.askSent"))
                    note = ""
                    listViewModel.refreshMyAsks(vault)
                }
                .onFailure { Toast.error(it.message ?: t("error.generic")) }
            busy = false
        }
    }

    fun withdraw(id: String) {
        scope.launch {
            runCatching {
                repo.collectionRequestsWithdraw(vault, "{\"request_id\":\"$id\"}")
            }
                .onSuccess {
                    Toast.info(t("shared.askWithdrawn"))
                    listViewModel.refreshMyAsks(vault)
                }
                .onFailure { Toast.error(it.message ?: t("error.generic")) }
        }
    }

    androidx.compose.material3.AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(t("shared.askTitle")) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                if (catalog.isEmpty()) {
                    BaluardTextField(
                        value = pickedId,
                        onValueChange = { pickedId = it; pickedName = "" },
                        label = t("shared.pasteId"),
                        singleLine = true,
                    )
                } else {
                    catalog.forEach { entry ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { pickedId = entry.id; pickedName = entry.name }
                                .padding(vertical = 6.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Icon(
                                imageVector = if (pickedId == entry.id) {
                                    Icons.Default.Check
                                } else {
                                    Icons.Default.ChevronRight
                                },
                                contentDescription = null,
                                tint = if (pickedId == entry.id) {
                                    MaterialTheme.colorScheme.tertiary
                                } else {
                                    MaterialTheme.colorScheme.onSurfaceVariant
                                },
                                modifier = Modifier.size(16.dp),
                            )
                            Spacer(Modifier.width(8.dp))
                            Text(
                                text = entry.name,
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurface,
                            )
                        }
                    }
                    if (pickedId.isBlank()) {
                        BaluardTextField(
                            value = pickedId,
                            onValueChange = { pickedId = it; pickedName = "" },
                            label = t("shared.pasteId"),
                            singleLine = true,
                        )
                    }
                }

                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    listOf("read", "write").forEach { level ->
                        androidx.compose.material3.FilterChip(
                            selected = access == level,
                            onClick = { access = level },
                            label = {
                                Text(if (level == "read") t("shared.read") else t("shared.write"))
                            },
                        )
                    }
                }

                BaluardTextField(
                    value = note,
                    onValueChange = { if (it.length <= 500) note = it },
                    label = t("shared.note"),
                    placeholder = t("shared.noteHint"),
                    singleLine = false,
                    minLines = 2,
                )

                BaluardOutlinedButton(
                    text = if (busy) t("common.sending") else t("shared.sendAsk"),
                    onClick = { submit() },
                    enabled = pickedId.isNotBlank() && !busy,
                    modifier = Modifier.fillMaxWidth(),
                )

                if (myAsks.isNotEmpty()) {
                    Text(
                        text = t("shared.myAsks"),
                        style = MaterialTheme.typography.labelLarge,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    myAsks.forEach { ask ->
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                text = catalog.firstOrNull { it.id == ask.collectionId }?.name
                                    ?: ask.collectionId.take(8),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurface,
                                modifier = Modifier.weight(1f),
                            )
                            TextButton(onClick = { withdraw(ask.id) }) {
                                Text(t("shared.withdraw"))
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) { Text(t("common.close")) }
        },
    )
}

// Displays the pairing code as the requester shows it: caps with a
// dash after the first four characters. The field's value stays
// normalized (uppercase, no dash), so approval matching is untouched.
private val PairingCodeVisualTransformation = VisualTransformation { text ->
    val raw = text.text.filter { it != '-' }.uppercase()
    val out = StringBuilder(raw.length + 1)
    raw.forEachIndexed { i, c ->
        if (i == 4) out.append('-')
        out.append(c)
    }
    TransformedText(
        AnnotatedString(out.toString()),
        object : OffsetMapping {
            override fun originalToTransformed(offset: Int): Int =
                if (offset <= 4) offset else offset + 1

            override fun transformedToOriginal(offset: Int): Int =
                if (offset <= 4) offset else (offset - 1).coerceAtMost(raw.length)
        },
    )
}

@Composable
private fun StandaloneApprovalsCard(
    vault: MobileVault,
    revision: Int,
) {
    val repo = remember { VaultRepository() }
    ApprovalRequestsCard(
        vault = vault,
        revision = revision,
        titleKey = "deviceApproval.title",
        hintKey = "deviceApproval.hint",
        approvedKey = "deviceApproval.approved",
        failedKey = "deviceApproval.failed",
        fetch = { repo.enrollRequests(vault) },
        approve = { code, pw -> repo.approveEnroll(vault, code, pw) },
        deny = { reqId, epoch -> repo.denyEnroll(vault, reqId, epoch) },
    )
    ApprovalRequestsCard(
        vault = vault,
        revision = revision,
        titleKey = "standaloneApproval.title",
        hintKey = "standaloneApproval.hint",
        approvedKey = "standaloneApproval.approved",
        failedKey = "standaloneApproval.failed",
        fetch = { repo.standaloneRequests(vault) },
        approve = { code, pw -> repo.approveStandalone(vault, code, pw) },
        deny = { reqId, epoch -> repo.denyStandalone(vault, reqId, epoch) },
    )
}

@Composable
private fun ApprovalRequestsCard(
    vault: MobileVault,
    revision: Int,
    titleKey: String,
    hintKey: String,
    approvedKey: String,
    failedKey: String,
    fetch: suspend () -> MobileStandaloneRequestsState,
    approve: suspend (String, String) -> String,
    deny: suspend (String, Long) -> String,
) {
    val scope = rememberCoroutineScope()
    var state by remember(vault) {
        mutableStateOf(MobileStandaloneRequestsState(canApprove = false, requests = emptyList()))
    }
    var code by remember(vault) { mutableStateOf("") }
    var password by remember(vault) { mutableStateOf("") }
    var busy by remember(vault) { mutableStateOf(false) }

    var fetchError by remember(vault) { mutableStateOf<String?>(null) }
    var expiresAtMs by remember(vault) { mutableStateOf(0L) }
    var tick by remember(vault) { mutableIntStateOf(0) }

    suspend fun refresh() {
        runCatching { fetch() }
            .onSuccess {
                state = it
                fetchError = null
                expiresAtMs =
                    if (it.requests.isEmpty()) 0L
                    else Clock.currentTimeMillis() + it.requests.first().expiresInSecs * 1000L
            }
            .onFailure { err -> fetchError = err.message ?: t("deviceApproval.refreshFailed") }
    }

    LaunchedEffect(vault, revision) {
        while (true) {
            refresh()
            kotlinx.coroutines.delay(30_000L)
        }
    }

    // Refresh on app foreground: a pending request can arrive while the
    // screen is backgrounded, and the 30 s poll alone would miss it.
    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) {
        scope.launch { refresh() }
    }

    if (expiresAtMs > 0L) {
        LaunchedEffect(vault, expiresAtMs) {
            while (Clock.currentTimeMillis() < expiresAtMs) {
                tick++
                kotlinx.coroutines.delay(1_000L)
            }
        }
    }

    fetchError?.let { msg ->
        Text(
            text = msg,
            color = MaterialTheme.colorScheme.error,
            style = MaterialTheme.typography.bodySmall,
            modifier = Modifier.padding(horizontal = 16.dp),
        )
    }

    // Subtle entry: fade + short rise so a new approval request reads as
    // arriving, not popping in.
    AnimatedVisibility(
        visible = state.canApprove && state.requests.isNotEmpty(),
        enter = fadeIn(tween(260, easing = EaseOutCubic)) +
            slideInVertically(tween(260, easing = EaseOutCubic)) { it / 12 },
        exit = fadeOut(tween(180)),
    ) {
        Column {
        SectionCard(
        title = t(titleKey, state.requests.size),
        modifier = Modifier.padding(horizontal = 16.dp),
        trailing = {
            TextButton(
                onClick = { scope.launch { refresh() } },
                enabled = !busy,
            ) {
                Text(
                    text = t("standaloneApproval.checkNow"),
                    style = MaterialTheme.typography.labelMedium,
                )
            }
        },
    ) {
        Text(
            text = t(hintKey),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        val remaining = if (expiresAtMs > 0L) {
            // reading tick re-evaluates the countdown every second
            val _ticked = tick
            (expiresAtMs - Clock.currentTimeMillis()) / 1000
        } else 0
        if (remaining > 0) {
            Spacer(Modifier.height(4.dp))
            Text(
                text = t("deviceApproval.expiresIn", remaining),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        Spacer(Modifier.height(10.dp))
        BaluardTextField(
            value = code,
            onValueChange = { code = it.filter { c -> c != '-' }.uppercase().take(8) },
            label = t("standaloneApproval.codePlaceholder"),
            mono = true,
            enabled = !busy,
            visualTransformation = PairingCodeVisualTransformation,
            modifier = Modifier.fillMaxWidth(),
        )
        Spacer(Modifier.height(8.dp))
        BaluardTextField(
            value = password,
            onValueChange = { password = it },
            label = t("standaloneApproval.passwordPlaceholder"),
            isPassword = true,
            enabled = !busy,
            modifier = Modifier.fillMaxWidth(),
        )
        Spacer(Modifier.height(10.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            if (state.requests.size == 1) {
                BaluardOutlinedButton(
                    text = t("standaloneApproval.deny"),
                    enabled = !busy,
                    onClick = {
                        val first = state.requests.firstOrNull() ?: return@BaluardOutlinedButton
                        busy = true
                        scope.launch {
                            runCatching { deny(first.reqId, first.epoch) }
                                .onSuccess { refresh() }
                                .onFailure { err ->
                                    Toast.error(err.message ?: t(failedKey))
                                }
                            busy = false
                        }
                    },
                    // weight keeps this beside the weighted Approve button;
                    // the component's internal fillMaxWidth would otherwise
                    // take the whole row and collapse Approve to zero width.
                    modifier = Modifier.weight(1f),
                )
            }
            BaluardPrimaryButton(
                text = t("standaloneApproval.approve"),
                enabled = !busy && code.trim().isNotEmpty() && password.isNotEmpty(),
                loading = busy,
                onClick = {
                    val trimmedCode = code.trim()
                    val pw = password
                    if (busy || trimmedCode.isEmpty() || pw.isEmpty()) return@BaluardPrimaryButton
                    busy = true
                    scope.launch {
                        runCatching { approve(trimmedCode, pw) }
                            .onSuccess {
                                code = ""
                                password = ""
                                Toast.success(t(approvedKey))
                                refresh()
                            }
                            .onFailure { err ->
                                val msg = when (err) {
                                    is BaluardException.WrongPassword -> t("login.wrongPassword")
                                    else -> err.message ?: t(failedKey)
                                }
                                Toast.error(msg)
                            }
                        busy = false
                    }
                },
                modifier = Modifier.weight(1f),
            )
        }
        if (state.requests.size > 1) {
            Spacer(Modifier.height(6.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                state.requests.forEachIndexed { idx, item ->
                    BaluardOutlinedButton(
                        text = "${t("standaloneApproval.deny")} #${idx + 1} (${item.reqId.take(6)})",
                        enabled = !busy,
                        onClick = {
                            busy = true
                            scope.launch {
                                runCatching { deny(item.reqId, item.epoch) }
                                    .onSuccess { refresh() }
                                    .onFailure { err ->
                                        Toast.error(err.message ?: t(failedKey))
                                    }
                                busy = false
                            }
                        },
                        modifier = Modifier.weight(1f),
                    )
                }
            }
        }
    }
        Spacer(Modifier.height(14.dp))
        }
    }
}
