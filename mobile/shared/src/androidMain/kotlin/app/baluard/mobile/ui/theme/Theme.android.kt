package app.baluard.mobile.ui.theme

import androidx.compose.runtime.Composable
import androidx.compose.ui.text.PlatformTextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.font.FontVariation
import androidx.compose.ui.text.font.FontWeight
import baluard_mobile.shared.generated.resources.Res
import baluard_mobile.shared.generated.resources.inter_variable
import org.jetbrains.compose.resources.Font

@Composable
internal actual fun interVariableFont(weight: FontWeight): Font =
    Font(
        Res.font.inter_variable,
        weight = weight,
        style = FontStyle.Normal,
        variationSettings = FontVariation.Settings(FontVariation.weight(weight.weight)),
    )

internal actual fun platformTextStyleNoFontPadding(): PlatformTextStyle? =
    PlatformTextStyle(includeFontPadding = false)
