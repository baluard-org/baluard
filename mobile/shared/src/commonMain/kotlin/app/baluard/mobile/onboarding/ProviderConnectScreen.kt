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
import androidx.compose.runtime.collectAsState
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
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import app.baluard.mobile.MobileProvider
import app.baluard.mobile.i18n.t
import app.baluard.mobile.ui.components.BaluardAmbientBackground
import app.baluard.mobile.ui.components.BaluardCard
import app.baluard.mobile.ui.components.BaluardLogoBadge
import app.baluard.mobile.ui.components.BaluardOutlinedButton
import app.baluard.mobile.monetization.Entitlements
import app.baluard.mobile.ui.components.UpgradeSheet
import app.baluard.mobile.ui.components.BaluardPrimaryButton
import app.baluard.mobile.ui.components.BaluardTextField
import app.baluard.mobile.ui.BackPressHandler
import app.baluard.mobile.ui.theme.BaluardTheme

/**
 * Provider picker styled after Baluard design language.
 */
@Composable
fun ProviderConnectScreen(
    vm: ProviderFlowViewModel,
    onDeviceCodeStarted: () -> Unit,
    onPatConnected: () -> Unit,
    onCancelled: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    // M6: the typed PAT is a secret — plain `remember` only. Saved instance
    // state persists to disk and must never carry it; losing it on rotation
    // is correct behavior for a secret.
    var token by remember { mutableStateOf("") }
    var showPat by rememberSaveable { mutableStateOf(false) }
    var showOtherAuth by rememberSaveable { mutableStateOf(false) }

    // ADR 0102: connecting a provider exists to sync, so the whole flow is
    // paid on store builds. Collecting the state lets a purchase from the
    // sheet land live without navigation.
    val entitlement by Entitlements.state.collectAsState()
    if (!entitlement.syncUnlocked) {
        var showUpgrade by remember { mutableStateOf(false) }
        BackPressHandler(onBack = onCancelled)
        BaluardAmbientBackground {
            Column(
                modifier = Modifier.fillMaxSize().padding(24.dp),
                verticalArrangement = Arrangement.Center,
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                BaluardCard(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(16.dp)) {
                        Text(
                            t("upgrade.title"),
                            style = MaterialTheme.typography.titleMedium,
                            modifier = Modifier.padding(bottom = 8.dp),
                        )
                        Text(
                            t("upgrade.body"),
                            style = MaterialTheme.typography.bodyMedium,
                            modifier = Modifier.padding(bottom = 12.dp),
                        )
                        BaluardOutlinedButton(
                            text = t("upgrade.subscribe"),
                            onClick = { showUpgrade = true },
                            modifier = Modifier.fillMaxWidth(),
                        )
                        Spacer(Modifier.height(8.dp))
                        BaluardOutlinedButton(
                            text = t("common.back"),
                            onClick = onCancelled,
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                }
            }
            UpgradeSheet(shown = showUpgrade, onDismiss = { showUpgrade = false })
        }
        return
    }

    BaluardAmbientBackground {
        Column(
            modifier = Modifier
                .fillMaxSize()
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
                        onClick = onCancelled,
                    )
                }
            }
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
