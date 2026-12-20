package app.baluard.mobile.onboarding

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Cloud
import androidx.compose.material.icons.filled.Code
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Public
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonPrimitive
import app.baluard.mobile.MobileProvider
import app.baluard.mobile.i18n.t
import app.baluard.mobile.ui.components.BaluardAmbientBackground
import app.baluard.mobile.ui.components.BaluardCard
import app.baluard.mobile.ui.components.BaluardDivider
import app.baluard.mobile.ui.components.BaluardLogoBadge
import app.baluard.mobile.ui.components.BaluardOutlinedButton
import app.baluard.mobile.ui.components.BaluardPrimaryButton
import app.baluard.mobile.ui.components.BaluardTextField
import app.baluard.mobile.ui.theme.BaluardTheme

/**
 * Provider picker styled after Baluard design language.
 */
@Composable
fun ProviderConnectScreen(
    vm: ProviderFlowViewModel,
    onDeviceCodeStarted: () -> Unit,
    onPatConnected: () -> Unit,
    targetPathForCustom: (String) -> String = { "" },
    onCancelled: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    // M6: the typed PAT is a secret — plain `remember` only. Saved instance
    // state persists to disk and must never carry it; losing it on rotation
    // is correct behavior for a secret.
    var token by remember { mutableStateOf("") }
    var showPat by rememberSaveable { mutableStateOf(false) }
    var showOtherAuth by rememberSaveable { mutableStateOf(false) }
    var customProbeBusy by remember { mutableStateOf(false) }

    fun validateCustomUrlOrShowError(url: String): Boolean = when (validateCustomHttpsUrl(url)) {
        CustomUrlValidation.VALID -> true
        CustomUrlValidation.EMPTY -> false
        CustomUrlValidation.EMBEDDED_CREDENTIALS -> {
            vm.customProbeMsg = t("provider.customErrorEmbeddedCreds")
            false
        }
        CustomUrlValidation.UNSUPPORTED_SCHEME -> {
            vm.customProbeMsg = t("provider.customErrorScheme")
            false
        }
    }

    suspend fun runCustomProbe() {
        val url = vm.customUrl.trim()
        if (!validateCustomUrlOrShowError(url)) return
        customProbeBusy = true
        vm.customProbeOk = false
        vm.customProbeMsg = null
        vm.customTrustJson = null
        vm.customChangedJson = null
        try {
            val creds = buildCustomCredentialsJson(url, vm.customUsername, vm.customToken)
            val res = vm.probeCustom(url, creds)
            val obj = Json.parseToJsonElement(res) as? JsonObject
            val ok = obj?.get("ok")?.jsonPrimitive?.content == "true"
            if (ok) {
                vm.customProbeOk = true
                vm.customProbeMsg = t("provider.customProbeOk")
            } else {
                val kind = obj?.get("kind")?.jsonPrimitive?.content ?: "unreachable"
                val detail = obj?.get("detail")?.jsonPrimitive?.content ?: ""
                when (kind) {
                    "host-untrusted" -> {
                        vm.customTrustJson = detail
                        vm.customProbeMsg = t("provider.customTrustAsk")
                    }
                    "host-changed" -> {
                        vm.customChangedJson = detail
                        vm.customProbeMsg = t("provider.customChangedTitle")
                    }
                    else -> vm.customProbeMsg = detail.ifEmpty { kind }
                }
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            vm.customProbeMsg = (e.message ?: "").removePrefix("detail=").ifBlank { t("provider.errorConnection") }
        } finally {
            customProbeBusy = false
        }
    }

    BaluardAmbientBackground {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .imePadding()
                .verticalScroll(rememberScrollState())
                .padding(24.dp),
            verticalArrangement = Arrangement.Center,
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            BaluardLogoBadge(
                size = 64.dp,
                showTitle = true,
                subtitle = t("provider.subtitle"),
            )

            Spacer(Modifier.height(28.dp))

            BaluardCard(modifier = Modifier.fillMaxWidth()) {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    ProviderSelectCard(
                        title = t("provider.github"),
                        subtitle = t("provider.githubDesc"),
                        provider = MobileProvider.GIT_HUB,
                        icon = Icons.Default.Public,
                        selected = vm.provider == MobileProvider.GIT_HUB,
                        enabled = !vm.busy,
                        onSelect = { vm.selectProvider(MobileProvider.GIT_HUB) },
                    )
                    ProviderSelectCard(
                        title = t("provider.gitlab"),
                        subtitle = t("provider.gitlabDesc"),
                        provider = MobileProvider.GIT_LAB,
                        icon = Icons.Default.Code,
                        selected = vm.provider == MobileProvider.GIT_LAB,
                        enabled = !vm.busy,
                        onSelect = { vm.selectProvider(MobileProvider.GIT_LAB) },
                    )
                    ProviderSelectCard(
                        title = t("provider.bitbucket"),
                        subtitle = t("provider.bitbucketDesc"),
                        provider = MobileProvider.BITBUCKET,
                        icon = Icons.Default.Cloud,
                        selected = vm.provider == MobileProvider.BITBUCKET,
                        enabled = !vm.busy,
                        onSelect = { vm.selectProvider(MobileProvider.BITBUCKET) },
                    )
                    ProviderSelectCard(
                        title = t("provider.codeberg"),
                        subtitle = t("provider.codebergDesc"),
                        provider = MobileProvider.CODEBERG,
                        icon = Icons.Default.Key,
                        selected = vm.provider == MobileProvider.CODEBERG,
                        enabled = !vm.busy,
                        onSelect = { vm.selectProvider(MobileProvider.CODEBERG) },
                    )
                }

                vm.error?.let {
                    Spacer(Modifier.height(12.dp))
                    SelectionContainer {
                        Text(
                            text = it,
                            color = MaterialTheme.colorScheme.error,
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                }

                Spacer(Modifier.height(18.dp))

                if (vm.stage is ProviderFlowViewModel.Stage.WebAuth) {
                    WebAuthCard(vm = vm)
                } else if (vm.busy) {
                    Box(modifier = Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
                        CircularProgressIndicator(color = MaterialTheme.colorScheme.primary)
                    }
                } else if (showPat) {
                    BaluardTextField(
                        value = token,
                        onValueChange = { token = it },
                        label = t("provider.patLabel"),
                        placeholder = t("provider.patPlaceholder"),
                        singleLine = true,
                        // M6: a pasted PAT must not be legible over the
                        // shoulder or in screenshots.
                        isPassword = true,
                    )
                    Spacer(Modifier.height(12.dp))
                    BaluardPrimaryButton(
                        text = t("provider.patConnect"),
                        onClick = {
                            scope.launch {
                                vm.connectPat(token)
                                if (vm.stage is ProviderFlowViewModel.Stage.Repos) onPatConnected()
                            }
                        },
                        enabled = token.isNotBlank(),
                    )
                    Spacer(Modifier.height(8.dp))
                    BaluardOutlinedButton(
                        text = t("common.back"),
                        onClick = { showPat = false },
                    )
                } else {
                    when (vm.provider) {
                        MobileProvider.CODEBERG, MobileProvider.BITBUCKET -> {
                            // Web sign-in is the one-tap path, PAT/API token is the fallback.
                            BaluardPrimaryButton(
                                text = t("provider.continueWebSignIn"),
                                onClick = { scope.launch { vm.startWebOAuth() } },
                            )
                            Spacer(Modifier.height(8.dp))
                            BaluardOutlinedButton(
                                text = t("provider.usePatInstead"),
                                onClick = { showPat = true },
                            )
                        }
                        MobileProvider.GIT_HUB -> {
                            // Web sign-in first: one Authorize tap in the
                            // phone's browser, no code transcription.
                            BaluardPrimaryButton(
                                text = t("provider.continueWebSignIn"),
                                onClick = { scope.launch { vm.startWebOAuth() } },
                            )
                            Spacer(Modifier.height(4.dp))
                            TextButton(
                                onClick = { showPat = true },
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text(t("provider.usePatInstead"))
                            }
                            TextButton(
                                onClick = { showOtherAuth = !showOtherAuth },
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text(t("provider.otherOptions"))
                            }
                            AnimatedVisibility(visible = showOtherAuth) {
                                BaluardOutlinedButton(
                                    text = t("provider.continueBrowser"),
                                    onClick = {
                                        scope.launch {
                                            vm.startDeviceFlow()
                                            if (vm.stage is ProviderFlowViewModel.Stage.DeviceCode) onDeviceCodeStarted()
                                        }
                                    },
                                )
                            }
                        }
                        else -> {
                            BaluardPrimaryButton(
                                text = t("provider.continueBrowser"),
                                onClick = {
                                    scope.launch {
                                        vm.startDeviceFlow()
                                        if (vm.stage is ProviderFlowViewModel.Stage.DeviceCode) onDeviceCodeStarted()
                                    }
                                },
                            )
                            Spacer(Modifier.height(8.dp))
                            BaluardOutlinedButton(
                                text = t("provider.usePatInstead"),
                                onClick = { showPat = true },
                            )
                        }
                    }
                    Spacer(Modifier.height(8.dp))
                    BaluardOutlinedButton(
                        text = t("common.back"),
                        onClick = {
                            vm.clearCustomSecrets()
                            onCancelled()
                        },
                    )

                    Spacer(Modifier.height(12.dp))
                    BaluardDivider()
                    Spacer(Modifier.height(4.dp))

                    TextButton(
                        onClick = { vm.customShow = !vm.customShow },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(t("provider.customToggle"))
                        Spacer(Modifier.width(4.dp))
                        Icon(
                            imageVector = if (vm.customShow) Icons.Default.ExpandLess else Icons.Default.ExpandMore,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp),
                        )
                    }

                    AnimatedVisibility(visible = vm.customShow) {
                        Column(
                            modifier = Modifier.fillMaxWidth().padding(top = 8.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Text(
                                text = t("provider.customHint"),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                            BaluardTextField(
                                value = vm.customUrl,
                                onValueChange = {
                                    vm.customUrl = it
                                    vm.customProbeOk = false
                                    vm.customProbeMsg = null
                                    vm.customTrustJson = null
                                    vm.customChangedJson = null
                                },
                                label = t("provider.customUrlLabel"),
                                placeholder = t("provider.customUrlPlaceholder"),
                                singleLine = true,
                                enabled = !customProbeBusy,
                            )
                            BaluardTextField(
                                value = vm.customUsername,
                                onValueChange = {
                                    vm.customUsername = it
                                    vm.customProbeOk = false
                                    vm.customProbeMsg = null
                                },
                                label = t("provider.customUsernameLabel"),
                                placeholder = t("provider.customUsernamePlaceholder"),
                                singleLine = true,
                                enabled = !customProbeBusy,
                            )
                            BaluardTextField(
                                value = vm.customToken,
                                onValueChange = {
                                    vm.customToken = it
                                    vm.customProbeOk = false
                                    vm.customProbeMsg = null
                                },
                                label = t("provider.customTokenLabel"),
                                placeholder = t("provider.customTokenPlaceholder"),
                                isPassword = true,
                                singleLine = true,
                                enabled = !customProbeBusy,
                            )

                            vm.customProbeMsg?.let { msg ->
                                Text(
                                    text = msg,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = if (vm.customProbeOk) {
                                        MaterialTheme.colorScheme.onSurfaceVariant
                                    } else {
                                        MaterialTheme.colorScheme.error
                                    },
                                )
                            }

                            vm.customTrustJson?.let { trustJson ->
                                HostKeyNoticeCard(
                                    detailJson = trustJson,
                                    isChanged = false,
                                    busy = customProbeBusy,
                                    onTrust = { attemptId ->
                                        scope.launch {
                                            customProbeBusy = true
                                            try {
                                                vm.trustCustomHostKey(attemptId)
                                                runCustomProbe()
                                            } catch (e: CancellationException) {
                                                throw e
                                            } catch (e: Exception) {
                                                vm.customProbeMsg = (e.message ?: "").removePrefix("detail=")
                                                customProbeBusy = false
                                            }
                                        }
                                    },
                                )
                            }

                            vm.customChangedJson?.let { changedJson ->
                                HostKeyNoticeCard(
                                    detailJson = changedJson,
                                    isChanged = true,
                                    busy = customProbeBusy,
                                    onTrust = null,
                                )
                            }

                            BaluardOutlinedButton(
                                text = t("provider.customProbe"),
                                onClick = { scope.launch { runCustomProbe() } },
                                enabled = !customProbeBusy && vm.customUrl.isNotBlank(),
                            )
                            BaluardPrimaryButton(
                                text = t("provider.customClone"),
                                onClick = {
                                    val url = vm.customUrl.trim()
                                    if (!validateCustomUrlOrShowError(url)) return@BaluardPrimaryButton
                                    val creds = buildCustomCredentialsJson(url, vm.customUsername, vm.customToken)
                                    val target = targetPathForCustom(url)
                                    vm.cloneCustom(url, target, creds)
                                },
                                enabled = !customProbeBusy && vm.customUrl.isNotBlank(),
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun HostKeyNoticeCard(
    detailJson: String,
    isChanged: Boolean,
    busy: Boolean,
    onTrust: ((String) -> Unit)?,
) {
    val obj = runCatching { Json.parseToJsonElement(detailJson) as? JsonObject }.getOrNull()
    val inner = obj?.get("host_key_untrusted") as? JsonObject
    val fp = inner?.get("fingerprint")?.jsonPrimitive?.content
        ?: obj?.get("fingerprint")?.jsonPrimitive?.content
    val attemptId = inner?.get("attempt_id")?.jsonPrimitive?.content
        ?: obj?.get("attempt_id")?.jsonPrimitive?.content

    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        if (!fp.isNullOrBlank()) {
            SelectionContainer {
                Text(
                    text = fp,
                    style = MaterialTheme.typography.bodySmall,
                    color = if (isChanged) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface,
                )
            }
        }
        if (isChanged) {
            Text(
                text = t("provider.customChangedDesc"),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error,
            )
        } else if (onTrust != null && !attemptId.isNullOrBlank()) {
            BaluardOutlinedButton(
                text = t("provider.customTrustConfirm"),
                onClick = { onTrust(attemptId) },
                enabled = !busy,
            )
        }
    }
}

@Composable
private fun WebAuthCard(vm: ProviderFlowViewModel) {
    // Poll every 2s; `true` flips the stage to Repos (the App router takes
    // over), `null` is terminal and shows vm.error below. Pending keeps the
    // loop alive. The loop dies with composition (Back leaves the stage).
    LaunchedEffect(Unit) {
        while (isActive) {
            delay(2_000)
            if (vm.pollWebOAuth() != false) break
        }
    }
    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Text(
            text = t("provider.webAuthTitle"),
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.Bold,
        )
        Text(
            text = t("provider.webAuthBody"),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Box(modifier = Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
            CircularProgressIndicator(color = MaterialTheme.colorScheme.primary)
        }
        // vm.error renders in the screen-level slot; no duplicate here.
        BaluardOutlinedButton(
            text = t("common.back"),
            onClick = { vm.backToPickProvider() },
        )
    }
}

@Composable
private fun ProviderSelectCard(
    title: String,
    subtitle: String,
    provider: MobileProvider,
    icon: ImageVector,
    selected: Boolean,
    enabled: Boolean,
    onSelect: () -> Unit,
) {
    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .border(
                width = if (selected) 1.5.dp else 1.dp,
                color = if (selected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.5f),
                shape = RoundedCornerShape(12.dp),
            )
            .clickable(enabled = enabled, onClick = onSelect),
        shape = RoundedCornerShape(12.dp),
        color = if (selected) MaterialTheme.colorScheme.surfaceContainerHigh else MaterialTheme.colorScheme.surface,
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(14.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Box(
                modifier = Modifier
                    .size(36.dp)
                    .clip(RoundedCornerShape(10.dp))
                    .background(
                        if (selected) MaterialTheme.colorScheme.primary.copy(alpha = 0.2f)
                        else MaterialTheme.colorScheme.surfaceContainer,
                    ),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    imageVector = icon,
                    contentDescription = null,
                    tint = if (selected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.size(20.dp),
                )
            }

            Spacer(Modifier.width(12.dp))

            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = title,
                    style = MaterialTheme.typography.bodyLarge.copy(fontWeight = FontWeight.Bold),
                    color = MaterialTheme.colorScheme.onSurface,
                )
                Text(
                    text = subtitle,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }

            if (selected) {
                Box(
                    modifier = Modifier
                        .size(22.dp)
                        .clip(RoundedCornerShape(6.dp))
                        .background(BaluardTheme.colors.fillPrimary),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(
                        imageVector = Icons.Default.Check,
                        contentDescription = t("common.selected"),
                        tint = BaluardTheme.colors.onFillPrimary,
                        modifier = Modifier.size(14.dp),
                    )
                }
            }
        }
    }
}
