package app.baluard.mobile.tether

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import app.baluard.mobile.platform.AppPaths
import app.baluard.mobile.platform.Biometric
import app.baluard.mobile.platform.VaultRegistry

/**
 * Phone-side consent dialog for tethered browser requests (ADR 0114
 * decision 5b A). Displays vault-verified entry metadata and marks the
 * browser's claimed origin as a claim.
 */
@Composable
fun TetherConsentDialog() {
    val pending = TetherStore.pendingConsent ?: return
    val prompt = pending.prompt
    var uvError by remember(prompt.reqId) { mutableStateOf<String?>(null) }
    val vaultPath = remember(prompt.reqId) {
        runCatching { VaultRegistry.loadActiveVault() ?: AppPaths.defaultVaultPath() }.getOrNull()
    }
    val bioEnrolled = remember(vaultPath) {
        vaultPath != null && runCatching { Biometric().isEnrolled(vaultPath) }.getOrDefault(false)
    }
    val title = when (prompt.action) {
        "vault.get" -> "Fill password"
        "cipher.totp_code" -> "Copy 2FA code"
        "passkey.provider_register" -> "Save passkey"
        "passkey.provider_assert" -> "Sign in with passkey"
        "passkey.verify" -> "Verify master password"
        else -> "Browser request"
    }
    AlertDialog(
        onDismissRequest = { TetherStore.answerConsent(prompt.reqId, false) },
        title = { Text(title) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(
                    text = "Browser: ${pending.browserLabel}",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Text(
                    text = prompt.entryTitle,
                    style = MaterialTheme.typography.titleMedium,
                )
                prompt.entryUsername?.takeIf { it.isNotBlank() }?.let { user ->
                    Text(text = user, style = MaterialTheme.typography.bodyMedium)
                }
                prompt.entryDomain?.takeIf { it.isNotBlank() }?.let { dom ->
                    Text(
                        text = "Saved site: $dom",
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
                prompt.claimedOrigin?.takeIf { it.isNotBlank() }?.let { claim ->
                    Text(
                        text = "Browser claims: \"$claim\"",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Text(
                    text = "Did you just do this?",
                    style = MaterialTheme.typography.bodyMedium,
                )
                if (prompt.requiresUv && !bioEnrolled) {
                    Text(
                        text = "Enable biometric quick unlock to approve passkey requests.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                    )
                }
                uvError?.let { err ->
                    Text(
                        text = err,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                    )
                }
            }
        },
        confirmButton = {
            Column(
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp, androidx.compose.ui.Alignment.End),
                ) {
                    TextButton(onClick = { TetherStore.answerConsent(prompt.reqId, approved = false) }) {
                        Text("Deny")
                    }
                    Button(
                        enabled = !prompt.requiresUv || bioEnrolled,
                        onClick = {
                            if (prompt.requiresUv) {
                                val path = vaultPath ?: return@Button
                                Biometric().unlock(
                                    vaultKey = path,
                                    title = title,
                                    onSuccess = { kek ->
                                        kek.fill(0)
                                        TetherStore.answerConsent(
                                            reqId = prompt.reqId,
                                            approved = true,
                                            grantSite = false,
                                            uvVerified = true,
                                        )
                                    },
                                    onError = { _, msg -> uvError = msg },
                                )
                            } else {
                                TetherStore.answerConsent(prompt.reqId, approved = true, grantSite = false)
                            }
                        },
                    ) {
                        Text(if (prompt.requiresUv) "Verify & Allow" else "Allow once")
                    }
                }
                if (!prompt.requiresUv) {
                    prompt.grantDomain?.takeIf { it.isNotBlank() }?.let { domain ->
                        OutlinedButton(
                            modifier = Modifier.fillMaxWidth(),
                            onClick = { TetherStore.answerConsent(prompt.reqId, approved = true, grantSite = true) },
                        ) {
                            Text("Allow $domain for 30 min")
                        }
                    }
                }
            }
        },
    )
}
