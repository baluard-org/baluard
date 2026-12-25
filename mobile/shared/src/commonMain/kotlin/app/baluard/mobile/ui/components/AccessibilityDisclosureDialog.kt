package app.baluard.mobile.ui.components

import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.window.DialogProperties
import app.baluard.mobile.i18n.t

/** Prominent AccessibilityService disclosure; shown before enabling the service and on every retry. */
@Composable
fun AccessibilityDisclosureDialog(
    onAgree: () -> Unit,
    onDecline: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDecline,
        properties = DialogProperties(dismissOnClickOutside = false),
        title = { Text(t("settings.a11yDisclosureTitle")) },
        text = {
            Text(
                text = t("settings.a11yDisclosureBody"),
                style = MaterialTheme.typography.bodyMedium,
                modifier = Modifier.verticalScroll(rememberScrollState()),
            )
        },
        confirmButton = {
            TextButton(onClick = onAgree) { Text(t("settings.a11yDisclosureAccept")) }
        },
        dismissButton = {
            TextButton(onClick = onDecline) { Text(t("settings.a11yDisclosureDecline")) }
        },
    )
}
