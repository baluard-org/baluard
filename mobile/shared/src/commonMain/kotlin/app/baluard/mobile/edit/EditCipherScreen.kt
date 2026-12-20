package app.baluard.mobile.edit

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectDragGestures
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.ime
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.InsertDriveFile
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.DragHandle
import androidx.compose.material.icons.filled.Save
import androidx.compose.material.icons.filled.Star
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExposedDropdownMenuBox
import androidx.compose.material3.ExposedDropdownMenuDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.InputChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.MenuAnchorType
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Slider
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.Scaffold
import app.baluard.mobile.detail.cipherTypeWireTags
import app.baluard.mobile.ui.components.BaluardTopBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.derivedStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import androidx.compose.ui.zIndex
import kotlin.math.roundToInt
import kotlinx.coroutines.launch
import app.baluard.mobile.data.MobileCollectionInfo
import app.baluard.mobile.data.MobileFolderInfo
import app.baluard.mobile.MobileVault
import app.baluard.mobile.detail.FieldSpec
import app.baluard.mobile.detail.fieldsFor
import app.baluard.mobile.detail.formatBytes
import app.baluard.mobile.detail.typeLabelKey
import app.baluard.mobile.i18n.t
import app.baluard.mobile.platform.rememberImportFilePicker
import app.baluard.mobile.ui.toast.Toast
import app.baluard.mobile.ui.components.BaluardCard
import app.baluard.mobile.ui.components.BaluardOutlinedButton
import app.baluard.mobile.ui.components.BaluardPrimaryButton
import app.baluard.mobile.ui.components.BaluardTextField
import app.baluard.mobile.ui.components.CipherAvatar
import app.baluard.mobile.ui.components.SectionCard
import app.baluard.mobile.ui.E2eTags
import app.baluard.mobile.ui.theme.BaluardTheme
import androidx.compose.ui.platform.testTag

// Wire tags in UI order come from the shared schema (detail/cipherTypeWireTags);
// dropdown labels come from i18n.

/**
 * Edit form for all 8 cipher types styled after Baluard design language.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun EditCipherScreen(
    vault: MobileVault,
    cipherId: String?, // null = new
    viewModel: EditCipherViewModel,
    onSaved: () -> Unit,
    onDeleted: (permanent: Boolean) -> Unit = {},
    onCancelled: () -> Unit = {},
    // Autofill save handoff (Phase 6 P4): seeds the create form once, then
    // the caller drops the handoff so it cannot re-seed later.
    initialPrefill: app.baluard.mobile.platform.AutofillSavePrefill? = null,
    onPrefillConsumed: () -> Unit = {},
) {
    val form by viewModel.form.collectAsState()
    val folders by viewModel.folders.collectAsState()
    val collections by viewModel.collections.collectAsState()
    val allTags by viewModel.allTags.collectAsState()
    val scope = rememberCoroutineScope()
    var saving by remember { mutableStateOf(false) }
    var deleting by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    var attachmentError by remember { mutableStateOf<String?>(null) }
    var confirmDelete by remember { mutableStateOf(false) }
    var showNewFolderDialog by remember { mutableStateOf(false) }
    var newFolderName by remember { mutableStateOf("") }
    var creatingFolder by remember { mutableStateOf(false) }
    var newFolderError by remember { mutableStateOf<String?>(null) }
    val attachPicker = rememberImportFilePicker()
    // Password generator knobs (desktop parity: 8-64 slider + 3 toggles).
    var genLen by remember { mutableStateOf(16) }
    var genUpper by remember { mutableStateOf(true) }
    var genNums by remember { mutableStateOf(true) }
    var genSyms by remember { mutableStateOf(true) }
    var showGenOptions by remember { mutableStateOf(false) }

    LaunchedEffect(cipherId) {
        if (cipherId != null) {
            viewModel.load(vault, cipherId)
        } else {
            viewModel.reset()
            if (initialPrefill != null) {
                viewModel.prefillFromAutofill(initialPrefill)
                onPrefillConsumed()
            }
        }
        viewModel.loadFolders(vault)
        viewModel.loadCollections(vault)
        viewModel.loadTags(vault)
    }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            BaluardTopBar(
                title = if (cipherId == null) t("edit.newEntry") else t("edit.editEntry"),
                onBack = onCancelled,
            )
        },
    ) { padding ->
        val density = LocalDensity.current
        val focusManager = LocalFocusManager.current
        val keyboardController = LocalSoftwareKeyboardController.current
        val imeInsets = WindowInsets.ime
        val imeVisible by remember(density, imeInsets) {
            derivedStateOf { imeInsets.getBottom(density) > 0 }
        }
        val scrollBottomPadding by animateDpAsState(targetValue = if (imeVisible) 16.dp else 120.dp)
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .consumeWindowInsets(padding),
        ) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .imePadding()
                    .clickable(
                        interactionSource = remember { MutableInteractionSource() },
                        indication = null,
                    ) {
                        focusManager.clearFocus()
                        keyboardController?.hide()
                    }
                    .verticalScroll(rememberScrollState())
                    .padding(start = 16.dp, end = 16.dp, top = 12.dp, bottom = scrollBottomPadding),
                verticalArrangement = Arrangement.spacedBy(16.dp),
            ) {
            // Category / Type Selector Card
            BaluardCard(modifier = Modifier.fillMaxWidth()) {
                TypePicker(form.typeTag, editable = cipherId == null, onSelected = { viewModel.setType(it) })
            }

            // Basic Information Section
            SectionCard(title = t("edit.sectionItemDetails")) {
                BaluardTextField(
                    value = form.name,
                    onValueChange = { viewModel.setName(it) },
                    modifier = Modifier.testTag(E2eTags.EDIT_NAME),
                    label = t("edit.name"),
                    placeholder = t("edit.namePlaceholder"),
                    enabled = !saving,
                )

                Spacer(Modifier.height(12.dp))

                CheckboxRow(
                    label = t("edit.favorite"),
                    checked = form.favorite,
                    enabled = !saving,
                    onToggle = { viewModel.setFavorite(it) },
                    checkboxModifier = Modifier.testTag(E2eTags.EDIT_FAVORITE),
                )

                Spacer(Modifier.height(12.dp))

                CheckboxRow(
                    label = t("edit.reprompt"),
                    checked = form.reprompt,
                    enabled = !saving,
                    onToggle = { viewModel.setReprompt(it) },
                )

                Spacer(Modifier.height(12.dp))

                FolderPicker(
                    selectedId = form.folderId,
                    folders = folders,
                    enabled = !saving,
                    onSelect = { viewModel.setFolderId(it) },
                    onCreateNew = {
                        newFolderName = ""
                        newFolderError = null
                        showNewFolderDialog = true
                    },
                )

                if (collections.isNotEmpty()) {
                    Spacer(Modifier.height(12.dp))
                    CollectionPicker(
                        selected = form.collectionId,
                        isEdit = viewModel.isEdit,
                        collections = collections,
                        enabled = !saving,
                        onSelect = { key ->
                            when (key) {
                                "keep" -> viewModel.keepCurrentCollection()
                                "" -> viewModel.setCollectionId("")
                                else -> viewModel.setCollectionId(key)
                            }
                        },
                    )
                }
            }

            // Schema-driven Fields Section
            val fields = fieldsFor(form.typeTag)
            if (fields.isNotEmpty()) {
                SectionCard(title = t("edit.sectionCredentials")) {
                    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                        fields.forEach { spec ->
                            when {
                                form.typeTag == "login" && spec.wireKey == "password" -> {
                                    PasswordWithGenerator(
                                        value = form.values[spec.wireKey].orEmpty(),
                                        enabled = !saving,
                                        genLen = genLen,
                                        genUpper = genUpper,
                                        genNums = genNums,
                                        genSyms = genSyms,
                                        showOptions = showGenOptions,
                                        onValueChange = { viewModel.setField(spec.wireKey, it) },
                                        onLengthChange = { genLen = it },
                                        onUpperChange = { genUpper = it },
                                        onNumsChange = { genNums = it },
                                        onSymsChange = { genSyms = it },
                                        onToggleOptions = { showGenOptions = !showGenOptions },
                                        onGenerate = {
                                            scope.launch {
                                                // A failed generation must not wipe
                                                // the current password with "".
                                                val pw = viewModel.generatePassword(genLen, genUpper, genNums, genSyms)
                                                if (pw != null) {
                                                    viewModel.setField(spec.wireKey, pw)
                                                } else {
                                                    Toast.error(t("error.generic"))
                                                }
                                            }
                                        },
                                    )
                                }

                                form.typeTag == "card" && spec.wireKey == "number" -> {
                                    CardNumberField(
                                        value = form.values[spec.wireKey].orEmpty(),
                                        enabled = !saving,
                                        onValueChange = { viewModel.setField(spec.wireKey, it) },
                                    )
                                }

                                form.typeTag == "card" && spec.wireKey == "exp_month" -> {
                                    DropdownField(
                                        label = t("detail.f.expMonth"),
                                        selected = form.values[spec.wireKey].orEmpty(),
                                        options = listOf("" to "MM") + (1..12).map {
                                            val mm = it.toString().padStart(2, '0')
                                            mm to mm
                                        },
                                        enabled = !saving,
                                        onSelect = { viewModel.setField(spec.wireKey, it) },
                                    )
                                }

                                form.typeTag == "passport" && spec.wireKey == "sex" -> {
                                    DropdownField(
                                        label = t("detail.f.sex"),
                                        selected = form.values[spec.wireKey].orEmpty(),
                                        options = listOf("" to "--", "M" to "M", "F" to "F", "X" to "X"),
                                        enabled = !saving,
                                        onSelect = { viewModel.setField(spec.wireKey, it) },
                                    )
                                }

                                else -> BaluardTextField(
                                    value = form.values[spec.wireKey].orEmpty(),
                                    onValueChange = { viewModel.setField(spec.wireKey, it) },
                                    label = t(spec.labelKey),
                                    mono = true,
                                    isPassword = spec.sensitive,
                                    enabled = !saving,
                                )
                            }
                        }
                    }
                }
            }

            // Login-only: multi-URI list with match strategy + TOTP seed
            if (form.typeTag == "login") {
                // Drag-to-reorder: grab a row's handle, drag past a row's
                // midpoint, the list swaps live and the final order is what
                // save persists (first URI is the primary).
                val density = LocalDensity.current
                val uriSlotGapPx = with(density) { 12.dp.toPx() }
                var draggingIndex by remember { mutableIntStateOf(-1) }
                var dragOffsetPx by remember { mutableFloatStateOf(0f) }
                val rowHeights = remember { mutableStateListOf<Int>() }

                fun endUriDrag() { draggingIndex = -1; dragOffsetPx = 0f }

                SectionCard(title = t("edit.uris")) {
                    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                        form.uris.forEachIndexed { index, row ->
                            Column(
                                modifier = Modifier
                                    .zIndex(if (index == draggingIndex) 1f else 0f)
                                    .graphicsLayer { translationY = if (index == draggingIndex) dragOffsetPx else 0f }
                                    .onSizeChanged { size ->
                                        if (index < rowHeights.size) rowHeights[index] = size.height else rowHeights.add(size.height)
                                    },
                                verticalArrangement = Arrangement.spacedBy(6.dp),
                            ) {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                                ) {
                                    Box(
                                        modifier = Modifier
                                            .size(28.dp)
                                            .pointerInput("uri-reorder") {
                                                detectDragGestures(
                                                    onDragStart = {
                                                        draggingIndex = index
                                                        dragOffsetPx = 0f
                                                    },
                                                    onDrag = { change, drag ->
                                                        change.consume()
                                                        val current = draggingIndex
                                                        if (current == -1) return@detectDragGestures
                                                        dragOffsetPx += drag.y
                                                        val step = (rowHeights.getOrNull(current) ?: 0) + uriSlotGapPx
                                                        if (step <= 0f) return@detectDragGestures
                                                        val target = (current + (dragOffsetPx / step).roundToInt())
                                                            .coerceIn(0, form.uris.size - 1)
                                                        if (target != current) {
                                                            viewModel.moveUri(current, target)
                                                            dragOffsetPx -= (target - current) * step
                                                            draggingIndex = target
                                                        }
                                                    },
                                                    onDragEnd = { endUriDrag() },
                                                    onDragCancel = { endUriDrag() },
                                                )
                                            },
                                        contentAlignment = Alignment.Center,
                                    ) {
                                        Icon(
                                            imageVector = Icons.Default.DragHandle,
                                            contentDescription = t("edit.reorderUri"),
                                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                            modifier = Modifier.size(22.dp),
                                        )
                                    }
                                    BaluardTextField(
                                        value = row.uri,
                                        onValueChange = { viewModel.setUri(index, it) },
                                        label = t("edit.uriField"),
                                        placeholder = t("edit.uriPlaceholder"),
                                        enabled = !saving,
                                        mono = true,
                                        modifier = Modifier.weight(1f),
                                    )
                                    RemoveButton(t("edit.removeUri"), !saving) { viewModel.removeUri(index) }
                                }
                                DropdownField(
                                    label = t("edit.match"),
                                    selected = row.matchStrategy.orEmpty(),
                                    options = MATCH_STRATEGIES,
                                    enabled = !saving,
                                    onSelect = { viewModel.setUriMatch(index, it.ifEmpty { null }) },
                                )
                            }
                        }
                        AddButton(t("edit.addUri"), !saving) { viewModel.addUri() }
                    }
                }

                SectionCard(title = t("edit.totpUri")) {
                    BaluardTextField(
                        value = form.totpUri,
                        onValueChange = { viewModel.setTotpUri(it) },
                        label = null,
                        placeholder = t("edit.totpUriPlaceholder"),
                        mono = true,
                        enabled = !saving,
                    )
                }
            }

            // SSH keypair generation (desktop SshKeyGenerator parity)
            if (form.typeTag == "sshKey") {
                SectionCard(title = t("edit.sshGenerator")) {
                    var sshBusy by remember { mutableStateOf(false) }
                    var sshType by remember { mutableStateOf("mldsa44-ed25519") }
                    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                        DropdownField(
                            label = t("edit.sshAlgorithm"),
                            selected = sshType,
                            options = listOf(
                                "mldsa44-ed25519" to "edit.sshPq",
                                "ed25519" to "edit.sshEd25519",
                                "ecdsa256" to "edit.sshEcdsa",
                                "ecdsa384" to "edit.sshEcdsa384",
                                "ecdsa521" to "edit.sshEcdsa521",
                                "rsa" to "edit.sshRsa",
                                "rsa3072" to "edit.sshRsa3072",
                            ),
                            enabled = !saving && !sshBusy,
                            onSelect = { sshType = it },
                        )
                        TextButton(
                            onClick = {
                                sshBusy = true
                                scope.launch {
                                    val ok = viewModel.generateSshKey(vault, sshType)
                                    sshBusy = false
                                    if (!ok) error = t("edit.sshGenerateFailed")
                                }
                            },
                            enabled = !saving && !sshBusy,
                        ) {
                            Text(if (sshBusy) t("common.saving") else t("edit.sshGenerate"))
                        }
                    }
                }
            }

            // Tags
            SectionCard(title = t("edit.tags")) {
                TagsEditor(
                    tags = form.tags,
                    suggestions = allTags,
                    enabled = !saving,
                    onAdd = { viewModel.addTag(it) },
                    onRemove = { viewModel.removeTag(it) },
                )
            }

            // Custom Fields
            SectionCard(title = t("edit.customFields")) {
                Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    form.customFields.forEachIndexed { index, field ->
                        CustomFieldEditor(
                            field = field,
                            enabled = !saving,
                            onName = { viewModel.setCustomFieldName(index, it) },
                            onValue = { viewModel.setCustomFieldValue(index, it) },
                            onType = { viewModel.setCustomFieldType(index, it) },
                            onLinkedTarget = { viewModel.setCustomFieldLinkedTarget(index, it) },
                            onRemove = { viewModel.removeCustomField(index) },
                        )
                    }
                    AddButton(t("edit.addField"), !saving) { viewModel.addCustomField() }
                }
            }

            // Notes Section
            SectionCard(title = t("edit.notes")) {
                BaluardTextField(
                    value = form.notes,
                    onValueChange = { viewModel.setNotes(it) },
                    // The section header names it; a field label would double it.
                    label = null,
                    mono = true,
                    placeholder = t("edit.notesPlaceholder"),
                    singleLine = false,
                    minLines = 3,
                    enabled = !saving,
                )
            }

            // Attachments Section
            SectionCard(title = t("edit.attachments")) {
                val visibleExisting = form.existingAttachments.filterNot { it.id in form.removedAttachmentIds }
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    visibleExisting.forEach { att ->
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Icon(
                                imageVector = Icons.AutoMirrored.Filled.InsertDriveFile,
                                contentDescription = null,
                                tint = BaluardTheme.colors.textPrimary,
                                modifier = Modifier.size(18.dp),
                            )
                            Spacer(Modifier.width(10.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = att.filename,
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onSurface,
                                )
                                Text(
                                    text = formatBytes(att.size),
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            IconButton(
                                onClick = { viewModel.removeExistingAttachment(att.id) },
                                enabled = !saving,
                            ) {
                                Icon(
                                    imageVector = Icons.Default.Close,
                                    contentDescription = t("edit.removeAttachment"),
                                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                    }
                    form.pendingAttachments.forEachIndexed { index, att ->
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Icon(
                                imageVector = Icons.AutoMirrored.Filled.InsertDriveFile,
                                contentDescription = null,
                                tint = BaluardTheme.colors.textPrimary,
                                modifier = Modifier.size(18.dp),
                            )
                            Spacer(Modifier.width(10.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = att.filename,
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onSurface,
                                )
                                Text(
                                    text = "${formatBytes(att.bytes.size.toLong())} · ${t("edit.pendingAttachment")}",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = BaluardTheme.colors.textPrimary,
                                )
                            }
                            IconButton(
                                onClick = { viewModel.removePendingAttachment(index) },
                                enabled = !saving,
                            ) {
                                Icon(
                                    imageVector = Icons.Default.Close,
                                    contentDescription = t("edit.removeAttachment"),
                                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                    }
                    attachmentError?.let {
                        Text(
                            text = it,
                            color = MaterialTheme.colorScheme.error,
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                    AddButton(t("edit.addAttachment"), !saving) {
                        attachmentError = null
                        attachPicker(listOf("*/*"), EditCipherViewModel.MAX_ATTACHMENT_SIZE.toLong()) { picked ->
                            if (picked != null) {
                                if (!viewModel.addPendingAttachment(picked.name, picked.bytes)) {
                                    attachmentError = t("edit.attachmentTooLarge")
                                }
                            }
                        }
                    }
                }
            }

            Spacer(Modifier.height(16.dp))
            }

            Column(
                modifier = Modifier
                    .align(Alignment.BottomCenter)
                    .fillMaxWidth()
                    .imePadding(),
            ) {
                val hasError = error != null || viewModel.loadError != null
                if (hasError) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .background(MaterialTheme.colorScheme.background)
                            .padding(start = 16.dp, end = 16.dp, top = 8.dp, bottom = if (imeVisible) 8.dp else 0.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        error?.let {
                            Text(
                                text = it,
                                color = MaterialTheme.colorScheme.error,
                                style = MaterialTheme.typography.bodySmall,
                            )
                        }
                        viewModel.loadError?.let {
                            Text(
                                text = it,
                                color = MaterialTheme.colorScheme.error,
                                style = MaterialTheme.typography.bodySmall,
                            )
                        }
                    }
                }

                AnimatedVisibility(
                    visible = !imeVisible,
                    enter = fadeIn() + expandVertically(),
                    exit = fadeOut() + shrinkVertically(),
                ) {
                    Column(modifier = Modifier.fillMaxWidth()) {
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(40.dp)
                                .background(
                                    Brush.verticalGradient(
                                        colors = listOf(
                                            Color.Transparent,
                                            MaterialTheme.colorScheme.background,
                                        ),
                                    ),
                                ),
                        )
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .background(MaterialTheme.colorScheme.background)
                                .padding(start = 16.dp, end = 16.dp, top = 12.dp, bottom = 14.dp),
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            if (cipherId != null) {
                                val deleteEnabled = !saving && !deleting && viewModel.loadError == null
                                val dangerColor = MaterialTheme.colorScheme.error
                                Surface(
                                    onClick = { confirmDelete = true },
                                    enabled = deleteEnabled,
                                    shape = RoundedCornerShape(12.dp),
                                    color = dangerColor.copy(alpha = if (deleteEnabled) 0.12f else 0.05f),
                                    border = BorderStroke(
                                        1.dp,
                                        dangerColor.copy(alpha = if (deleteEnabled) 0.28f else 0.12f),
                                    ),
                                    modifier = Modifier
                                        .size(50.dp)
                                        .testTag(E2eTags.EDIT_DELETE),
                                ) {
                                    Box(contentAlignment = Alignment.Center) {
                                        Icon(
                                            imageVector = Icons.Default.Delete,
                                            contentDescription = t("detail.delete"),
                                            tint = dangerColor.copy(alpha = if (deleteEnabled) 1f else 0.38f),
                                            modifier = Modifier.size(20.dp),
                                        )
                                    }
                                }
                            }

                            Button(
                                onClick = onCancelled,
                                enabled = !saving && !deleting,
                                shape = RoundedCornerShape(12.dp),
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
                                    contentColor = MaterialTheme.colorScheme.onSurface,
                                    disabledContainerColor = MaterialTheme.colorScheme.surfaceContainerHigh.copy(alpha = 0.4f),
                                    disabledContentColor = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.4f),
                                ),
                                modifier = Modifier
                                    .weight(1f)
                                    .height(50.dp),
                            ) {
                                Text(
                                    text = t("common.cancel"),
                                    style = MaterialTheme.typography.labelLarge.copy(fontWeight = FontWeight.Bold),
                                    maxLines = 1,
                                )
                            }

                            BaluardPrimaryButton(
                                modifier = Modifier
                                    .weight(1f)
                                    .testTag(E2eTags.EDIT_SAVE),
                                text = if (saving) t("common.saving") else t("common.save"),
                                onClick = {
                                    saving = true
                                    error = null
                                    scope.launch {
                                        viewModel.save(vault)
                                            .onSuccess { saving = false; onSaved() }
                                            .onFailure {
                                                saving = false
                                                error = it.message?.removePrefix("detail=") ?: it.message
                                            }
                                    }
                                },
                                // A failed load leaves an empty form; saving would overwrite
                                // the entry with blank data.
                                enabled = form.name.isNotBlank() && viewModel.loadError == null && !deleting,
                                loading = saving,
                            )
                        }
                    }
                }
            }
        }
    }

    if (showNewFolderDialog) {
        AlertDialog(
            onDismissRequest = { if (!creatingFolder) showNewFolderDialog = false },
            title = { Text(t("edit.newFolderTitle")) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    BaluardTextField(
                        value = newFolderName,
                        onValueChange = {
                            newFolderName = it
                            newFolderError = null
                        },
                        label = t("edit.newFolderNameLabel"),
                        enabled = !creatingFolder,
                        singleLine = true,
                    )
                    newFolderError?.let { msg ->
                        Text(
                            text = msg,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.error,
                        )
                    }
                }
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        creatingFolder = true
                        newFolderError = null
                        scope.launch {
                            viewModel.createFolder(vault, newFolderName)
                                .onSuccess {
                                    creatingFolder = false
                                    showNewFolderDialog = false
                                    newFolderName = ""
                                }
                                .onFailure {
                                    creatingFolder = false
                                    newFolderError = it.message?.removePrefix("detail=") ?: it.message
                                }
                        }
                    },
                    enabled = !creatingFolder && newFolderName.isNotBlank(),
                ) {
                    Text(t("edit.newFolderCreate"))
                }
            },
            dismissButton = {
                TextButton(
                    onClick = { showNewFolderDialog = false },
                    enabled = !creatingFolder,
                ) {
                    Text(t("common.cancel"))
                }
            },
        )
    }

    if (confirmDelete && cipherId != null) {
        AlertDialog(
            onDismissRequest = { confirmDelete = false },
            title = { Text(t(if (viewModel.inTrash) "detail.deletePermanentTitle" else "detail.deleteTitle")) },
            text = { Text(t(if (viewModel.inTrash) "detail.deletePermanentBody" else "detail.deleteBody", form.name)) },
            confirmButton = {
                TextButton(
                    onClick = {
                        confirmDelete = false
                        val id = cipherId
                        deleting = true
                        scope.launch {
                            viewModel.delete(vault, id)
                                .onSuccess { onDeleted(viewModel.inTrash) }
                                .onFailure {
                                    deleting = false
                                    error = it.message?.removePrefix("detail=") ?: it.message
                                }
                        }
                    },
                    enabled = !deleting,
                ) {
                    Text(t("detail.delete"), color = MaterialTheme.colorScheme.error)
                }
            },
            dismissButton = {
                TextButton(onClick = { confirmDelete = false }) {
                    Text(t("common.cancel"))
                }
            },
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun TypePicker(tag: String, editable: Boolean, onSelected: (String) -> Unit) {
    if (!editable) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            CipherAvatar(name = tag, typeTag = tag, size = 36.dp)
            Spacer(Modifier.width(12.dp))
            Column {
                Text(
                    text = t("edit.typeLabel"),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Text(
                    text = t(typeLabelKey(tag)),
                    style = MaterialTheme.typography.bodyLarge.copy(fontWeight = FontWeight.Bold),
                    color = MaterialTheme.colorScheme.onSurface,
                )
            }
        }
        return
    }

    var expanded by remember { mutableStateOf(false) }
    ExposedDropdownMenuBox(expanded = expanded, onExpandedChange = { expanded = it }) {
        OutlinedTextField(
            value = t(typeLabelKey(tag)),
            onValueChange = {},
            readOnly = true,
            label = { Text(t("edit.typeLabel")) },
            singleLine = true,
            leadingIcon = {
                CipherAvatar(name = tag, typeTag = tag, size = 26.dp)
            },
            trailingIcon = { ExposedDropdownMenuDefaults.TrailingIcon(expanded) },
            shape = RoundedCornerShape(12.dp),
            colors = OutlinedTextFieldDefaults.colors(
                focusedContainerColor = MaterialTheme.colorScheme.surface,
                unfocusedContainerColor = MaterialTheme.colorScheme.surface,
                focusedBorderColor = BaluardTheme.colors.textPrimary,
                unfocusedBorderColor = MaterialTheme.colorScheme.outlineVariant,
            ),
            modifier = Modifier
                .fillMaxWidth()
                .menuAnchor(MenuAnchorType.PrimaryNotEditable),
        )
        ExposedDropdownMenu(
            expanded = expanded,
            onDismissRequest = { expanded = false },
            modifier = Modifier.background(MaterialTheme.colorScheme.surfaceContainerHigh),
        ) {
            cipherTypeWireTags.forEach { candidate ->
                DropdownMenuItem(
                    leadingIcon = {
                        CipherAvatar(name = candidate, typeTag = candidate, size = 24.dp)
                    },
                    text = {
                        Text(
                            text = t(typeLabelKey(candidate)),
                            style = MaterialTheme.typography.bodyMedium.copy(fontWeight = FontWeight.Medium),
                        )
                    },
                    onClick = {
                        onSelected(candidate)
                        expanded = false
                    },
                )
            }
        }
    }
}

/** URI match strategies on the wire; "" = desktop's "Default" (absent key). */
private val MATCH_STRATEGIES = listOf(
    "" to "edit.match.default",
    "domain" to "edit.match.domain",
    "host" to "edit.match.host",
    "startsWith" to "edit.match.startsWith",
    "exact" to "edit.match.exact",
    "regex" to "edit.match.regex",
    "never" to "edit.match.never",
)

/** Custom-field Linked targets, desktop AddEditCipherForm parity. */
private val LINKED_TARGETS: List<String> = listOf(
    "LoginUsername", "LoginPassword",
    "CardCardholderName", "CardNumber", "CardExpMonth", "CardExpYear", "CardCvv",
    "IdentityTitle", "IdentityFirstName", "IdentityMiddleName", "IdentityLastName",
    "IdentityUsername", "IdentityCompany", "IdentityEmail", "IdentityPhone",
    "IdentityAddress1", "IdentityAddress2", "IdentityAddress3",
    "IdentityCity", "IdentityState", "IdentityPostalCode", "IdentityCountry",
    "BankAccountBankName", "BankAccountNameOnAccount", "BankAccountAccountType",
    "BankAccountAccountNumber", "BankAccountRoutingNumber", "BankAccountBranchNumber",
    "BankAccountPin", "BankAccountSwiftCode", "BankAccountIban", "BankAccountBankContactPhone",
    "DriversLicenseFirstName", "DriversLicenseMiddleName", "DriversLicenseLastName",
    "DriversLicenseDateOfBirth", "DriversLicenseLicenseNumber", "DriversLicenseIssuingCountry",
    "DriversLicenseIssuingState",
    "DriversLicenseIssueDate", "DriversLicenseExpirationDate", "DriversLicenseIssuingAuthority",
    "DriversLicenseLicenseClass",
    "PassportSurname", "PassportGivenName", "PassportDateOfBirth", "PassportSex",
    "PassportBirthPlace", "PassportNationality", "PassportIssuingCountry",
    "PassportPassportNumber", "PassportPassportType", "PassportNationalIdNumber",
    "PassportIssuingAuthority", "PassportIssueDate", "PassportExpirationDate",
)

private fun linkedTargetLabelKey(target: String): String = when (target) {
    "LoginUsername", "IdentityUsername" -> "edit.username"
    "LoginPassword" -> "edit.password"
    "CardCardholderName" -> "detail.f.cardholder"
    "CardNumber" -> "detail.f.number"
    "CardExpMonth" -> "detail.f.expMonth"
    "CardExpYear" -> "detail.f.expYear"
    "CardCvv" -> "detail.f.code"
    "IdentityTitle" -> "detail.f.title"
    "IdentityFirstName" -> "detail.f.firstName"
    "IdentityMiddleName" -> "detail.f.middleName"
    "IdentityLastName" -> "detail.f.lastName"
    "IdentityCompany" -> "detail.f.company"
    "IdentityEmail" -> "detail.f.email"
    "IdentityPhone" -> "detail.f.phone"
    "IdentityAddress1" -> "detail.f.address1"
    "IdentityAddress2" -> "detail.f.address2"
    "IdentityAddress3" -> "detail.f.address3"
    "IdentityCity" -> "detail.f.city"
    "IdentityState" -> "detail.f.state"
    "IdentityPostalCode" -> "detail.f.postalCode"
    "IdentityCountry" -> "detail.f.country"
    "BankAccountBankName" -> "detail.f.bankName"
    "BankAccountNameOnAccount" -> "detail.f.nameOnAccount"
    "BankAccountAccountType" -> "detail.f.accountType"
    "BankAccountAccountNumber" -> "detail.f.accountNumber"
    "BankAccountRoutingNumber" -> "detail.f.routingNumber"
    "BankAccountBranchNumber" -> "detail.f.branchNumber"
    "BankAccountPin" -> "detail.f.pin"
    "BankAccountSwiftCode" -> "detail.f.swiftCode"
    "BankAccountIban" -> "detail.f.iban"
    "BankAccountBankContactPhone" -> "detail.f.bankPhone"
    "DriversLicenseFirstName" -> "detail.f.firstName"
    "DriversLicenseMiddleName" -> "detail.f.middleName"
    "DriversLicenseLastName" -> "detail.f.lastName"
    "DriversLicenseDateOfBirth" -> "detail.f.dateOfBirth"
    "DriversLicenseLicenseNumber" -> "detail.f.licenseNumber"
    "DriversLicenseIssuingCountry" -> "detail.f.issuingCountry"
    "DriversLicenseIssuingState" -> "detail.f.issuingState"
    "DriversLicenseIssueDate" -> "detail.f.issueDate"
    "DriversLicenseExpirationDate" -> "detail.f.expirationDate"
    "DriversLicenseIssuingAuthority" -> "detail.f.issuingAuthority"
    "DriversLicenseLicenseClass" -> "detail.f.licenseClass"
    "PassportSurname" -> "detail.f.surname"
    "PassportGivenName" -> "detail.f.givenName"
    "PassportDateOfBirth" -> "detail.f.dateOfBirth"
    "PassportSex" -> "detail.f.sex"
    "PassportBirthPlace" -> "detail.f.birthPlace"
    "PassportNationality" -> "detail.f.nationality"
    "PassportIssuingCountry" -> "detail.f.issuingCountry"
    "PassportPassportNumber" -> "detail.f.passportNumber"
    "PassportPassportType" -> "detail.f.passportType"
    "PassportNationalIdNumber" -> "detail.f.nationalId"
    "PassportIssuingAuthority" -> "detail.f.issuingAuthority"
    "PassportIssueDate" -> "detail.f.issueDate"
    "PassportExpirationDate" -> "detail.f.expirationDate"
    else -> target
}

@Composable
private fun CheckboxRow(label: String, checked: Boolean, enabled: Boolean, onToggle: (Boolean) -> Unit, checkboxModifier: Modifier = Modifier) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
        modifier = Modifier.fillMaxWidth(),
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodyMedium.copy(fontWeight = FontWeight.Medium),
            color = MaterialTheme.colorScheme.onSurface,
        )
        Checkbox(
            checked = checked,
            onCheckedChange = onToggle,
            enabled = enabled,
            modifier = checkboxModifier,
            colors = CheckboxDefaults.colors(
                checkedColor = MaterialTheme.colorScheme.primary,
                checkmarkColor = MaterialTheme.colorScheme.onPrimary,
            ),
        )
    }
}

@Composable
private fun FolderPicker(
    selectedId: String?,
    folders: List<MobileFolderInfo>,
    enabled: Boolean,
    onSelect: (String?) -> Unit,
    onCreateNew: () -> Unit,
) {
    // Desktop flatFolderTree parity: DFS order, parents before children,
    // depth shown as non-breaking-space indentation.
    val withDepth = foldersWithDepth(folders)
    val options: List<Pair<String, String>> =
        listOf("" to "edit.noFolder") + withDepth.map { (folder, depth) ->
            folder.id to "\u00A0".repeat(depth * 2) + folder.name
        }
    DropdownField(
        label = t("edit.folder"),
        selected = selectedId.orEmpty(),
        options = options,
        enabled = enabled,
        onSelect = { onSelect(it.ifEmpty { null }) },
        actionLabel = t("edit.newFolder"),
        onAction = onCreateNew,
    )
}

/** Shared-folder picker (space filing). Edit mode starts on "keep current":
* the wire get_cipher omits the stored collection, so an untouched picker
* must not clear it on save. Names pass through t() unchanged (the i18n
* fallback returns the key itself). */
@Composable
private fun CollectionPicker(
    selected: String?,
    isEdit: Boolean,
    collections: List<MobileCollectionInfo>,
    enabled: Boolean,
    onSelect: (String?) -> Unit,
) {
    val options: List<Pair<String, String>> = buildList {
        // Sentinels pre-resolved so user-defined names pass through DropdownField's
        // t() lookup unchanged (a name colliding with a real key would mistranslate).
        if (isEdit) add("keep" to t("edit.collectionKeepCurrent"))
        add("" to t("edit.collectionNone"))
        collections.forEach { add(it.id to it.name) }
    }
    val selectedKey = when {
        selected != null -> selected
        isEdit -> "keep"
        else -> ""
    }
    DropdownField(
        label = t("edit.sharedFolder"),
        selected = selectedKey,
        options = options,
        enabled = enabled,
        onSelect = { onSelect(it) },
    )
}

/** Labeled dropdown over (value, i18n key) options. Empty value = "unset". */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun DropdownField(
    label: String,
    selected: String,
    options: List<Pair<String, String>>,
    enabled: Boolean,
    onSelect: (String) -> Unit,
    actionLabel: String? = null,
    onAction: (() -> Unit)? = null,
) {
    var expanded by remember { mutableStateOf(false) }
    val selectedLabel = options.firstOrNull { it.first == selected }?.second?.let { t(it) } ?: selected
    ExposedDropdownMenuBox(expanded = expanded, onExpandedChange = { if (enabled) expanded = it }) {
        OutlinedTextField(
            value = selectedLabel,
            onValueChange = {},
            readOnly = true,
            label = { Text(label) },
            singleLine = true,
            trailingIcon = { ExposedDropdownMenuDefaults.TrailingIcon(expanded) },
            shape = RoundedCornerShape(12.dp),
            colors = OutlinedTextFieldDefaults.colors(
                focusedContainerColor = MaterialTheme.colorScheme.surface,
                unfocusedContainerColor = MaterialTheme.colorScheme.surface,
                focusedBorderColor = BaluardTheme.colors.textPrimary,
                unfocusedBorderColor = MaterialTheme.colorScheme.outlineVariant,
            ),
            modifier = Modifier
                .fillMaxWidth()
                .menuAnchor(MenuAnchorType.PrimaryNotEditable),
        )
        ExposedDropdownMenu(
            expanded = expanded,
            onDismissRequest = { expanded = false },
            modifier = Modifier.background(MaterialTheme.colorScheme.surfaceContainerHigh),
        ) {
            options.forEachIndexed { index, (value, labelKey) ->
                DropdownMenuItem(
                    text = { Text(if (labelKey.contains(".")) t(labelKey) else labelKey) },
                    onClick = {
                        onSelect(value)
                        expanded = false
                    },
                )
                if (index == 0 && actionLabel != null && onAction != null) {
                    DropdownMenuItem(
                        text = {
                            Text(
                                text = actionLabel,
                                color = MaterialTheme.colorScheme.primary,
                                fontWeight = FontWeight.Medium,
                            )
                        },
                        leadingIcon = {
                            Icon(
                                imageVector = Icons.Filled.Add,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.primary,
                            )
                        },
                        onClick = {
                            expanded = false
                            onAction()
                        },
                    )
                    if (options.size > 1) {
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    }
                }
            }
        }
    }
}

@Composable
private fun PasswordWithGenerator(
    value: String,
    enabled: Boolean,
    genLen: Int,
    genUpper: Boolean,
    genNums: Boolean,
    genSyms: Boolean,
    showOptions: Boolean,
    onValueChange: (String) -> Unit,
    onLengthChange: (Int) -> Unit,
    onUpperChange: (Boolean) -> Unit,
    onNumsChange: (Boolean) -> Unit,
    onSymsChange: (Boolean) -> Unit,
    onToggleOptions: () -> Unit,
    onGenerate: () -> Unit,
) {
    Column {
        BaluardTextField(
            value = value,
            onValueChange = onValueChange,
            modifier = Modifier.testTag(E2eTags.EDIT_PASSWORD),
            mono = true,
            label = t("edit.password"),
            isPassword = true,
            enabled = enabled,
        )
        Spacer(Modifier.height(6.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            TextButton(onClick = onGenerate, enabled = enabled) {
                Text(t("edit.generatePassword"))
            }
            TextButton(onClick = onToggleOptions, enabled = enabled) {
                Text(t("edit.generatorOptions"))
            }
        }
        if (showOptions) {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(
                    text = t("edit.genLength", genLen.toString()),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Slider(
                    value = genLen.toFloat(),
                    onValueChange = { onLengthChange(it.toInt()) },
                    valueRange = 8f..64f,
                    enabled = enabled,
                )
                SwitchRow(t("edit.genUpper"), genUpper, enabled, onUpperChange)
                SwitchRow(t("edit.genNumbers"), genNums, enabled, onNumsChange)
                SwitchRow(t("edit.genSymbols"), genSyms, enabled, onSymsChange)
            }
        }
    }
}

@Composable
private fun SwitchRow(label: String, checked: Boolean, enabled: Boolean, onToggle: (Boolean) -> Unit) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
        modifier = Modifier.fillMaxWidth(),
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurface,
        )
        Switch(checked = checked, onCheckedChange = onToggle, enabled = enabled)
    }
}

@Composable
private fun CardNumberField(value: String, enabled: Boolean, onValueChange: (String) -> Unit) {
    Column {
        detectCardBrand(value)?.let { brand ->
            Surface(
                shape = RoundedCornerShape(8.dp),
                color = MaterialTheme.colorScheme.primary.copy(alpha = 0.12f),
            ) {
                Text(
                    text = brand,
                    style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.Bold),
                    color = BaluardTheme.colors.textPrimary,
                    modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                )
            }
            Spacer(Modifier.height(4.dp))
        }
        BaluardTextField(
            value = formatCardNumber(value),
            onValueChange = { raw -> onValueChange(raw.filter(Char::isDigit).take(19)) },
            label = t("detail.f.number"),
            mono = true,
            enabled = enabled,
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun TagsEditor(
    tags: List<String>,
    suggestions: List<String>,
    enabled: Boolean,
    onAdd: (String) -> Unit,
    onRemove: (String) -> Unit,
) {
    var input by remember { mutableStateOf("") }
    // Desktop parity: existing tags minus chosen ones, prefix match, max 5.
    val suggestionsToShow = suggestions
        .filter { s -> input.isNotBlank() && s.contains(input.trim(), ignoreCase = true) }
        .filter { s -> tags.none { it.equals(s, ignoreCase = true) } }
        .take(5)
    Column {
        if (tags.isNotEmpty()) {
            FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                tags.forEach { tag ->
                    InputChip(
                        selected = false,
                        onClick = { onRemove(tag) },
                        label = { Text(tag) },
                        trailingIcon = {
                            Icon(Icons.Default.Close, contentDescription = t("edit.removeTag"), Modifier.size(14.dp))
                        },
                        enabled = enabled,
                    )
                }
            }
            Spacer(Modifier.height(8.dp))
        }
        OutlinedTextField(
            value = input,
            onValueChange = { input = it },
            label = null,
            placeholder = { Text(t("edit.tagPlaceholder")) },
            enabled = enabled,
            singleLine = true,
            shape = RoundedCornerShape(12.dp),
            colors = OutlinedTextFieldDefaults.colors(
                focusedContainerColor = MaterialTheme.colorScheme.surface,
                unfocusedContainerColor = MaterialTheme.colorScheme.surface,
                focusedBorderColor = BaluardTheme.colors.textPrimary,
                unfocusedBorderColor = MaterialTheme.colorScheme.outlineVariant,
            ),
            keyboardOptions = KeyboardOptions(imeAction = ImeAction.Done),
            keyboardActions = KeyboardActions(onDone = {
                if (input.isNotBlank()) { onAdd(input); input = "" }
            }),
            modifier = Modifier.fillMaxWidth(),
        )
        if (suggestionsToShow.isNotEmpty()) {
            Column {
                suggestionsToShow.forEach { s ->
                    DropdownMenuItem(
                        text = { Text(s) },
                        onClick = { onAdd(s); input = "" },
                    )
                }
            }
        }
        TextButton(
            onClick = {
                onAdd(input)
                input = ""
            },
            enabled = enabled && input.isNotBlank(),
        ) {
            Text(t("edit.addTag"))
        }
    }
}

@Composable
private fun CustomFieldEditor(
    field: CustomFieldEdit,
    enabled: Boolean,
    onName: (String) -> Unit,
    onValue: (String) -> Unit,
    onType: (String) -> Unit,
    onLinkedTarget: (String) -> Unit,
    onRemove: () -> Unit,
) {
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            BaluardTextField(
                value = field.name,
                onValueChange = onName,
                label = t("edit.fieldName"),
                enabled = enabled,
                modifier = Modifier.weight(1f),
            )
            RemoveButton(t("edit.removeField"), enabled, onRemove)
        }
        DropdownField(
            label = t("edit.fieldType"),
            selected = field.fieldType,
            options = listOf(
                "Text" to "edit.fieldType.text",
                "Hidden" to "edit.fieldType.hidden",
                "Boolean" to "edit.fieldType.boolean",
                "Linked" to "edit.fieldType.linked",
            ),
            enabled = enabled,
            onSelect = onType,
        )
        when {
            field.isLinked -> DropdownField(
                label = t("edit.linkedTarget"),
                selected = field.linkedTarget.orEmpty(),
                options = LINKED_TARGETS.map { it to linkedTargetLabelKey(it) },
                enabled = enabled,
                onSelect = onLinkedTarget,
            )
            field.isBoolean -> Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(
                    text = field.name.ifBlank { t("edit.fieldType.boolean") },
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurface,
                )
                Switch(
                    checked = field.value == "true",
                    onCheckedChange = { onValue(if (it) "true" else "false") },
                    enabled = enabled,
                )
            }
            else -> BaluardTextField(
                value = field.value,
                onValueChange = onValue,
                label = t("edit.fieldValue"),
                mono = true,
                isPassword = field.fieldType == "Hidden",
                enabled = enabled,
            )
        }
    }
}

@Composable
private fun AddButton(label: String, enabled: Boolean, onClick: () -> Unit) {
    TextButton(onClick = onClick, enabled = enabled) {
        Icon(Icons.Default.Add, contentDescription = null, Modifier.size(16.dp))
        Spacer(Modifier.width(6.dp))
        Text(label)
    }
}

@Composable
private fun RemoveButton(label: String, enabled: Boolean, onClick: () -> Unit) {
    TextButton(onClick = onClick, enabled = enabled) {
        Icon(Icons.Default.Close, contentDescription = label, Modifier.size(16.dp))
    }
}
