package app.baluard.mobile.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import baluard_mobile.shared.generated.resources.Res
import baluard_mobile.shared.generated.resources.atkinson_mono_bold
import baluard_mobile.shared.generated.resources.atkinson_mono_regular
import baluard_mobile.shared.generated.resources.inter_bold
import baluard_mobile.shared.generated.resources.inter_medium
import baluard_mobile.shared.generated.resources.inter_regular
import baluard_mobile.shared.generated.resources.inter_semibold
import baluard_mobile.shared.generated.resources.morris_roman
import org.jetbrains.compose.resources.Font

// ── Baluard brand palette ────────────────────────────────────────────────────
// Synced with desktop/src/app.css. Desktop dark layout: page bg #091315,
// sidebar #0F2022, list column #14292C, detail #193236. Mobile maps the LIST
// column as its page bg and the sidebar tone as cards/inputs (Esteban's
// mapping: app bg #14292C, search input and cards #0F2022).
//   Light: Baluard Light (Melange Redux Light base, EstebanForge widget accents).

private val Lime          = Color(0xFFB3E55C)   // primary action (dark)
private val DeepTeal      = Color(0xFF102427)   // on-primary text (both modes)
private val SidebarSurf   = Color(0xFF0F2022)   // dark cards + inputs (desktop sidebar tone)
private val ListPanel     = Color(0xFF14292C)   // dark page background (desktop list column)
private val DetailPanel   = Color(0xFF193236)   // dark focused / strip / surfaceContainerHigh
private val Border        = Color(0xFF1D3A3D)   // dark borders / outline
private val ErrorDark     = Color(0xFFF87171)   // dark error text/icons (4.9-6.8:1 on all surfaces)
private val TextPrimary   = Color(0xFFF3F4F6)   // on-dark primary text
private val TextSecondary = Color(0xFFD3DDDE)   // on-dark secondary text
private val MutedDark     = Color(0xFFA2B7BA)   // on-dark muted text
private val Lavender      = Color(0xFFCFC6F9)   // dark accent (secondary)
private val WarningDark   = Color(0xFFFCD34D)   // dark warning
private val Success       = Color(0xFF10B981)   // dark success / tertiary
private val White         = Color(0xFFFFFFFF)

private val PaperBg       = Color(0xFFEDE6E0)   // light page background (desktop list column)
private val SidebarWarm   = Color(0xFFE9E1DB)   // light cards + inputs (desktop sidebar tone)
private val DetailWarm    = Color(0xFFE2DAD3)   // light focused / surfaceContainerHigh (desktop detail)
private val BorderWarm    = Color(0xFFA98A78)   // light borders / outline
private val TextWarm      = Color(0xFF423324)   // light primary text
private val TextWarm2     = Color(0xFF54433A)   // light secondary text
private val MutedWarm     = Color(0xFF695647)   // light muted (>=4.6:1 on all surfaces)
private val GreenFill     = Color(0xFF34593E)   // light primary fill (7.1:1 with OnFill)
private val GreenInk      = Color(0xFF274634)   // light green as text/icons
private val OnFill        = Color(0xFFF6F2EE)   // ink on light fills
private val OrangeAccent  = Color(0xFFB45309)   // light accent (totp bar, focus)
private val OrangeInk     = Color(0xFF94400A)   // accent as text (text-safe)
private val WarningWarm   = Color(0xFF7A5308)   // light warning (>=4.6:1 on all surfaces)
private val SuccessWarm   = Color(0xFF376346)   // light success
private val RedWarm       = Color(0xFF993A33)   // light error (>=4.7:1 on light surfaces)
private val RedWarmInk    = Color(0xFF7D2E29)   // error text on tinted containers

@Immutable
data class BaluardSemanticColors(
    val isDark: Boolean,
    val warning: Color,
    val warningContainer: Color,
    val onWarning: Color,
    val success: Color,
    val textSecondary: Color,
    /** Primary as ink (text/icons): lime in dark, deep green in light (WCAG 1.4.3). */
    val textPrimary: Color,
    /** Primary as a fill (buttons/progress): lime in dark, deep green in light. */
    val fillPrimary: Color,
    /** Ink on fillPrimary: deep teal in dark, warm paper in light. */
    val onFillPrimary: Color,
)

private val DarkSemanticColors = BaluardSemanticColors(
    isDark = true,
    warning = WarningDark,
    warningContainer = Color(0xFF78350F).copy(alpha = 0.25f),
    onWarning = WarningDark,
    success = Success,
    textSecondary = TextSecondary,
    textPrimary = Lime,
    fillPrimary = Lime,
    onFillPrimary = DeepTeal,
)

private val LightSemanticColors = BaluardSemanticColors(
    isDark = false,
    warning = WarningWarm,
    warningContainer = WarningWarm.copy(alpha = 0.14f),
    onWarning = WarningWarm,
    success = SuccessWarm,
    textSecondary = TextWarm2,
    textPrimary = GreenInk,
    fillPrimary = GreenFill,
    onFillPrimary = OnFill,
)

private val LocalBaluardColors = staticCompositionLocalOf { DarkSemanticColors }

object BaluardTheme {
    val colors: BaluardSemanticColors
        @Composable get() = LocalBaluardColors.current
}

private val BaluardDark = darkColorScheme(
    primary                = Lime,
    onPrimary              = DeepTeal,
    primaryContainer       = Border,
    onPrimaryContainer     = Lime,
    secondary              = Lavender,
    onSecondary            = DeepTeal,
    secondaryContainer     = ListPanel,
    onSecondaryContainer   = Lavender,
    tertiary               = Success,
    onTertiary             = DeepTeal,
    tertiaryContainer      = ListPanel,
    onTertiaryContainer    = Success,
    background             = ListPanel,
    onBackground           = TextPrimary,
    surface                = ListPanel,
    onSurface              = TextPrimary,
    surfaceVariant         = SidebarSurf,
    onSurfaceVariant       = MutedDark,
    surfaceContainer       = SidebarSurf,
    surfaceContainerHigh   = DetailPanel,
    surfaceContainerHighest= DetailPanel,
    outline                = Border,
    outlineVariant         = Border,
    error                  = ErrorDark,
    onError                = White,
    errorContainer         = Color(0xFF7F1D1D).copy(alpha = 0.35f),
    onErrorContainer       = Color(0xFFFCA5A5),
)

private val BaluardLight = lightColorScheme(
    primary                = GreenFill,
    onPrimary              = OnFill,
    primaryContainer       = DetailWarm,
    onPrimaryContainer     = GreenInk,
    secondary              = OrangeAccent,
    onSecondary            = OnFill,
    secondaryContainer     = SidebarWarm,
    onSecondaryContainer   = OrangeInk,
    tertiary               = SuccessWarm,
    onTertiary             = OnFill,
    tertiaryContainer      = SidebarWarm,
    onTertiaryContainer    = SuccessWarm,
    background             = PaperBg,
    onBackground           = TextWarm,
    surface                = PaperBg,
    onSurface              = TextWarm,
    surfaceVariant         = SidebarWarm,
    onSurfaceVariant       = MutedWarm,
    surfaceContainer       = SidebarWarm,
    surfaceContainerHigh   = DetailWarm,
    surfaceContainerHighest= DetailWarm,
    outline                = BorderWarm,
    outlineVariant         = BorderWarm,
    error                  = RedWarm,
    onError                = OnFill,
    errorContainer         = RedWarm.copy(alpha = 0.12f),
    onErrorContainer       = RedWarmInk,
)

/**
 * Baluard brand theme.
 *
 * Colors: synced with desktop/src/app.css (dark: Deep Forest Teal / Lime Accent;
 * light: Baluard Light, warm paper with deep green and burnt orange). Follows
 * OS dark-mode by default.
 */
@Composable
fun BaluardTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit,
) {
    val semantic = if (darkTheme) DarkSemanticColors else LightSemanticColors
    CompositionLocalProvider(LocalBaluardColors provides semantic) {
        MaterialTheme(
            colorScheme = if (darkTheme) BaluardDark else BaluardLight,
            typography = baluardTypography(),
            content = content,
        )
    }
}

/**
 * Default UI sans-serif (Inter, OFL 1.1) for consistent cross-OS metrics,
 * with cv05 (tailed l) and zero (slashed 0) enabled.
 *
 * Inter reads about one weight step heavier than Roboto at the same
 * nominal weight, so each static cut is served one step down: code that
 * asks for Medium renders Regular, SemiBold renders Medium, and so on.
 * Without the shift every weight-tuned call site reads too bold.
 */
val BaluardSans: FontFamily
    @Composable get() = FontFamily(
        Font(Res.font.inter_regular, FontWeight.Normal),
        Font(Res.font.inter_regular, FontWeight.Medium),
        Font(Res.font.inter_medium, FontWeight.SemiBold),
        Font(Res.font.inter_semibold, FontWeight.Bold),
        Font(Res.font.inter_bold, FontWeight.ExtraBold),
    )

@Composable
private fun baluardTypography(): Typography {
    val sans = BaluardSans
    val base = Typography()
    val features = "cv05, zero"
    return Typography(
        displayLarge   = base.displayLarge.copy(fontFamily = sans, fontFeatureSettings = features),
        displayMedium  = base.displayMedium.copy(fontFamily = sans, fontFeatureSettings = features),
        displaySmall   = base.displaySmall.copy(fontFamily = sans, fontFeatureSettings = features),
        headlineLarge  = base.headlineLarge.copy(fontFamily = sans, fontFeatureSettings = features),
        headlineMedium = base.headlineMedium.copy(fontFamily = sans, fontFeatureSettings = features),
        headlineSmall  = base.headlineSmall.copy(fontFamily = sans, fontFeatureSettings = features),
        titleLarge     = base.titleLarge.copy(fontFamily = sans, fontFeatureSettings = features),
        titleMedium    = base.titleMedium.copy(fontFamily = sans, fontFeatureSettings = features),
        titleSmall     = base.titleSmall.copy(fontFamily = sans, fontFeatureSettings = features),
        bodyLarge      = base.bodyLarge.copy(fontFamily = sans, fontFeatureSettings = features),
        bodyMedium     = base.bodyMedium.copy(fontFamily = sans, fontFeatureSettings = features),
        bodySmall      = base.bodySmall.copy(fontFamily = sans, fontFeatureSettings = features),
        labelLarge     = base.labelLarge.copy(fontFamily = sans, fontFeatureSettings = features),
        labelMedium    = base.labelMedium.copy(fontFamily = sans, fontFeatureSettings = features),
        labelSmall     = base.labelSmall.copy(fontFamily = sans, fontFeatureSettings = features),
    )
}

/**
 * Baluard brand typeface (Morris Roman Blackletter).
 * Used when mentioning "Baluard" alone in headings/brand headers.
 */
/**
 * Field mono (Atkinson Hyperlegible Mono, OFL 1.1): purpose-built
 * confusable-character disambiguation (0/O, 1/l/I) for secrets,
 * identifiers, and note text. The family carries no ligatures.
 */
val BaluardMono: FontFamily
    @Composable get() = FontFamily(
        Font(Res.font.atkinson_mono_regular),
        Font(Res.font.atkinson_mono_bold, FontWeight.Bold),
    )

@Composable
fun brandFontFamily(): FontFamily {
    return FontFamily(
        Font(Res.font.morris_roman),
    )
}
