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
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp

/**
 * Phone-side consent dialog for tethered browser requests (ADR 0114
 * decision 5b A). Displays vault-verified entry metadata and marks the
 * browser's claimed origin as a claim.
 */
@Composable
fun TetherConsentDialog() {
    val pending = TetherStore.pendingConsent ?: return
    val prompt = pending.prompt
    val title = when (prompt.action) {
        "vault.get" -> "Fill password"
        "cipher.totp_code" -> "Copy 2FA code"
        else -> "Browser request"
    }
    AlertDialog(
        onDismissRequest = { TetherStore.answerConsent(false) },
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
                    TextButton(onClick = { TetherStore.answerConsent(approved = false) }) {
                        Text("Deny")
                    }
                    Button(onClick = { TetherStore.answerConsent(approved = true, grantSite = false) }) {
                        Text("Allow once")
                    }
                }
                prompt.grantDomain?.takeIf { it.isNotBlank() }?.let { domain ->
                    OutlinedButton(
                        modifier = Modifier.fillMaxWidth(),
                        onClick = { TetherStore.answerConsent(approved = true, grantSite = true) },
                    ) {
                        Text("Allow $domain for 30 min")
                    }
                }
            }
        },
    )
}
