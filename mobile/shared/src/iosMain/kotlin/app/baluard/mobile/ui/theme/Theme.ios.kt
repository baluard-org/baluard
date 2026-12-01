package app.baluard.mobile.ui.theme

import androidx.compose.ui.text.PlatformTextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.runtime.Composable
import baluard_mobile.shared.generated.resources.Res
import baluard_mobile.shared.generated.resources.inter_variable
import org.jetbrains.compose.resources.Font

// Variable axes are not reachable through the iOS resource Font in
// compose-resources 1.9.3; iOS falls back to the default instance (iOS is
// unshipped, so this matches its current plaintext renderers).
@Composable
internal actual fun interVariableFont(weight: FontWeight): Font =
    Font(Res.font.inter_variable, weight = weight)

internal actual fun platformTextStyleNoFontPadding(): PlatformTextStyle? = null
