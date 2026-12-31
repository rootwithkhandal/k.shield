package com.khandal.kshield.app.ui.theme

import android.content.Context
import android.os.Build
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.ColorScheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/** The user's theme choice; stored by the view model. */
enum class ThemeMode { SYSTEM, LIGHT, DARK }

/**
 * The user's accent color; stored by the view model. No red, yellow or green: those are the status
 * colors, and a button in one of them would read as a result.
 */
enum class ThemeAccent {
    /** Hyperbox indigo-violet accent (280° OKLCH) over monochrome-first neutrals (285° OKLCH). */
    TEAL,
    BLUE,
    PURPLE,
    PINK,
    /** Nearly grey, for a quieter look. */
    GRAPHITE,

    /** The colors Android picks from the wallpaper; Android 12 and later. */
    WALLPAPER,
    ;

    /** False for [WALLPAPER] before Android 12, which has no wallpaper colors. */
    val available: Boolean get() = this != WALLPAPER || Build.VERSION.SDK_INT >= Build.VERSION_CODES.S
}

/**
 * Hyperbox UI (`DESIGN.md`) spacing, radius, and hairline-stroke tokens mapped onto a 4dp grid.
 */
object HyperboxTokens {
    val Space1 = 4.dp
    val Space2 = 8.dp
    val Space3 = 12.dp
    val Space4 = 16.dp
    val Space6 = 24.dp
    val Space8 = 32.dp
    val Space12 = 48.dp

    val RadiusXs = 4.dp
    val RadiusSm = 6.dp
    val RadiusMd = 8.dp
    val RadiusLg = 12.dp
    val RadiusXl = 16.dp

    val Hairline = 1.dp
}

// Hyperbox UI Light — OKLCH-derived (neutral hue 285°, accent hue 280°), AAA text contrast.
// Darker chrome ground (#EAEAED) floats pure-white island cards (#FFFFFF) with #E3E3E7 hairlines.
private val LightColors = lightColorScheme(
    primary = Color(0xFF5F4DF0),            // accent-solid oklch(0.5426 0.2327 280)
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFE8EBFF),   // accent-soft  oklch(0.9450 0.0320 280)
    onPrimaryContainer = Color(0xFF3B3198), // accent       oklch(0.3931 0.1609 280)
    secondary = Color(0xFF35353B),          // fg-muted     oklch(0.3313 0.0105 285)
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFF1F1F5), // island-high
    onSecondaryContainer = Color(0xFF0A0A0B),
    tertiary = Color(0xFF3B3198),           // accent
    onTertiary = Color(0xFFFFFFFF),
    tertiaryContainer = Color(0xFFE8EBFF),
    onTertiaryContainer = Color(0xFF3B3198),
    error = Color(0xFF83171D),              // danger       oklch(0.3983 0.1422 24.2)
    onError = Color(0xFFFFFFFF),
    errorContainer = Color(0xFFFDE7E5),     // danger-soft
    onErrorContainer = Color(0xFF83171D),
    background = Color(0xFFEAEAED),         // chrome       oklch(0.9370 0.0050 285)
    onBackground = Color(0xFF0A0A0B),       // fg           oklch(0.1452 0.0021 285)
    surface = Color(0xFFEAEAED),            // chrome ground for bars/scaffolding
    onSurface = Color(0xFF0A0A0B),          // fg
    surfaceVariant = Color(0xFFF1F1F5),
    onSurfaceVariant = Color(0xFF35353B),   // fg-muted
    outline = Color(0xFFD0D0D6),            // line-strong  oklch(0.8605 0.0070 285)
    outlineVariant = Color(0xFFE3E3E7),     // line         oklch(0.9167 0.0055 285)
    inverseSurface = Color(0xFF19191C),
    inverseOnSurface = Color(0xFFF7F7F8),
    inversePrimary = Color(0xFFC4CAFF),
    surfaceDim = Color(0xFFE3E3E7),
    surfaceBright = Color(0xFFFFFFFF),
    surfaceContainerLowest = Color(0xFFFFFFFF),  // canvas / island
    surfaceContainerLow = Color(0xFFFFFFFF),     // island oklch(1.0 0 0)
    surfaceContainer = Color(0xFFF9F9FC),        // surface oklch(0.9830 0.0040 285)
    surfaceContainerHigh = Color(0xFFF1F1F5),    // island-hover
    surfaceContainerHighest = Color(0xFFE7E7EB), // island-pressed
)

// Hyperbox UI Dark — OKLCH-derived (neutral hue 285°, accent hue 280°), AAA text contrast.
// Deep chrome ground (#111114) floats crisp obsidian island cards (#19191C) with #29292C hairlines.
private val DarkColors = darkColorScheme(
    primary = Color(0xFFC4CAFF),            // accent       oklch(0.8514 0.0743 280)
    onPrimary = Color(0xFF171636),
    primaryContainer = Color(0xFF232442),   // accent-soft  oklch(0.2750 0.0550 280)
    onPrimaryContainer = Color(0xFFC4CAFF), // accent
    secondary = Color(0xFFE0E0E2),          // fg-muted     oklch(0.9073 0.0027 285)
    onSecondary = Color(0xFF111114),
    secondaryContainer = Color(0xFF202023), // island-high
    onSecondaryContainer = Color(0xFFF7F7F8),
    tertiary = Color(0xFF8182FF),           // accent-solid oklch(0.6653 0.1809 280)
    onTertiary = Color(0xFF111115),
    tertiaryContainer = Color(0xFF232442),
    onTertiaryContainer = Color(0xFFC4CAFF),
    error = Color(0xFFFFBBBD),              // danger       oklch(0.8551 0.0789 16.9)
    onError = Color(0xFF43191D),
    errorContainer = Color(0xFF43191D),     // danger-soft
    onErrorContainer = Color(0xFFFFBBBD),
    background = Color(0xFF111114),         // chrome       oklch(0.1800 0.0060 285)
    onBackground = Color(0xFFF7F7F8),       // fg           oklch(0.9764 0.0013 285)
    surface = Color(0xFF111114),            // chrome ground for bars/scaffolding
    onSurface = Color(0xFFF7F7F8),          // fg
    surfaceVariant = Color(0xFF202023),
    onSurfaceVariant = Color(0xFFB7B7BB),   // fg-subtle    oklch(0.7800 0.0060 285)
    outline = Color(0xFF3B3B3F),            // line-strong  oklch(0.3528 0.0080 285)
    outlineVariant = Color(0xFF29292C),     // line         oklch(0.2815 0.0065 285)
    inverseSurface = Color(0xFFF7F7F8),
    inverseOnSurface = Color(0xFF111114),
    inversePrimary = Color(0xFF5F4DF0),
    surfaceDim = Color(0xFF111115),         // canvas
    surfaceBright = Color(0xFF27272B),
    surfaceContainerLowest = Color(0xFF111115),  // canvas oklch(0.1810 0.0064 285)
    surfaceContainerLow = Color(0xFF19191C),     // island oklch(0.2150 0.0060 285)
    surfaceContainer = Color(0xFF161619),        // surface oklch(0.2030 0.0061 285)
    surfaceContainerHigh = Color(0xFF202023),    // island-hover
    surfaceContainerHighest = Color(0xFF27272B), // island-pressed
)

/**
 * Semantic status colors calibrated from Hyperbox UI's OKLCH status hues (success 163°, warning
 * 81°, danger 17°). Always paired with an icon and label, never color alone.
 */
object StatusColors {
    val Good = Color(0xFF2E9E72)
    val Warning = Color(0xFFD99A2B)
    val Critical = Color(0xFFD4484E)

    /** Glyph drawn on top of each status color; dark on amber for high contrast. */
    val OnGood = Color(0xFFFFFFFF)
    val OnWarning = Color(0xFF1F1600)
    val OnCritical = Color(0xFFFFFFFF)
}

// Hyperbox UI radius scale: xs=4dp, sm=6dp, md=8dp, lg=12dp, xl=16dp.
private val AppShapes = Shapes(
    extraSmall = RoundedCornerShape(4.dp),
    small = RoundedCornerShape(6.dp),
    medium = RoundedCornerShape(8.dp),
    large = RoundedCornerShape(12.dp),
    extraLarge = RoundedCornerShape(16.dp),
)

// Hyperbox UI type ramp (compact, crisp Swiss/Geist proportions).
private val AppTypography = Typography(
    displayLarge = TextStyle(fontSize = 44.sp, lineHeight = 50.sp, fontWeight = FontWeight.SemiBold, letterSpacing = (-0.5).sp),
    displayMedium = TextStyle(fontSize = 32.sp, lineHeight = 38.sp, fontWeight = FontWeight.SemiBold, letterSpacing = (-0.3).sp),
    headlineMedium = TextStyle(fontSize = 22.sp, lineHeight = 28.sp, fontWeight = FontWeight.SemiBold, letterSpacing = (-0.2).sp),
    headlineSmall = TextStyle(fontSize = 20.sp, lineHeight = 26.sp, fontWeight = FontWeight.SemiBold, letterSpacing = (-0.2).sp),
    titleLarge = TextStyle(fontSize = 20.sp, lineHeight = 28.sp, fontWeight = FontWeight.SemiBold, letterSpacing = (-0.15).sp),
    titleMedium = TextStyle(fontSize = 15.sp, lineHeight = 22.sp, fontWeight = FontWeight.SemiBold),
    titleSmall = TextStyle(fontSize = 14.sp, lineHeight = 20.sp, fontWeight = FontWeight.SemiBold),
    bodyLarge = TextStyle(fontSize = 14.sp, lineHeight = 22.sp, fontWeight = FontWeight.Normal),
    bodyMedium = TextStyle(fontSize = 13.sp, lineHeight = 18.sp, fontWeight = FontWeight.Normal),
    bodySmall = TextStyle(fontSize = 12.sp, lineHeight = 16.sp, fontWeight = FontWeight.Normal),
    labelLarge = TextStyle(fontSize = 13.sp, lineHeight = 16.sp, fontWeight = FontWeight.Medium),
    labelMedium = TextStyle(fontSize = 12.sp, lineHeight = 16.sp, fontWeight = FontWeight.Medium),
    labelSmall = TextStyle(fontSize = 11.sp, lineHeight = 14.sp, fontWeight = FontWeight.Medium, fontFamily = FontFamily.SansSerif),
)

/** Same in every accent, so an error looks the same whatever the user picked. */
private val ErrorLight = Color(0xFF83171D)
private val OnErrorLight = Color(0xFFFFFFFF)
private val ErrorContainerLight = Color(0xFFFDE7E5)
private val OnErrorContainerLight = Color(0xFF83171D)
private val ErrorDark = Color(0xFFFFBBBD)
private val OnErrorDark = Color(0xFF43191D)
private val ErrorContainerDark = Color(0xFF43191D)
private val OnErrorContainerDark = Color(0xFFFFBBBD)

/**
 * A full scheme around [hue] (CIELAB degrees), with Material 3's tones for each role; [chroma] sets
 * how colorful the accent is. Secondary is a muted version of the same hue, tertiary is 60° on.
 */
internal fun accentColorScheme(hue: Double, chroma: Double, dark: Boolean): ColorScheme {
    val p = TonalPalette(hue, chroma)
    val s = TonalPalette(hue, minOf(chroma, 16.0))
    val t = TonalPalette(hue + 60, minOf(chroma, 24.0))
    val n = TonalPalette(hue, minOf(chroma / 4, 4.0))
    val nv = TonalPalette(hue, minOf(chroma / 2, 8.0))
    fun TonalPalette.at(tone: Int) = Color(argb(tone))
    return if (dark) {
        darkColorScheme(
            primary = p.at(80), onPrimary = p.at(20), primaryContainer = p.at(30), onPrimaryContainer = p.at(90),
            secondary = s.at(80), onSecondary = s.at(20), secondaryContainer = s.at(30), onSecondaryContainer = s.at(90),
            tertiary = t.at(80), onTertiary = t.at(20), tertiaryContainer = t.at(30), onTertiaryContainer = t.at(90),
            error = ErrorDark, onError = OnErrorDark,
            errorContainer = ErrorContainerDark, onErrorContainer = OnErrorContainerDark,
            background = n.at(6), onBackground = n.at(90), surface = n.at(6), onSurface = n.at(90),
            surfaceVariant = nv.at(30), onSurfaceVariant = nv.at(80), outline = nv.at(60), outlineVariant = nv.at(30),
            inverseSurface = n.at(90), inverseOnSurface = n.at(20), inversePrimary = p.at(40), surfaceTint = p.at(80),
            surfaceDim = n.at(6), surfaceBright = n.at(24),
            surfaceContainerLowest = n.at(4), surfaceContainerLow = n.at(10), surfaceContainer = n.at(12),
            surfaceContainerHigh = n.at(17), surfaceContainerHighest = n.at(22),
        )
    } else {
        lightColorScheme(
            primary = p.at(40), onPrimary = p.at(100), primaryContainer = p.at(90), onPrimaryContainer = p.at(10),
            secondary = s.at(40), onSecondary = s.at(100), secondaryContainer = s.at(90), onSecondaryContainer = s.at(10),
            tertiary = t.at(40), onTertiary = t.at(100), tertiaryContainer = t.at(90), onTertiaryContainer = t.at(10),
            error = ErrorLight, onError = OnErrorLight,
            errorContainer = ErrorContainerLight, onErrorContainer = OnErrorContainerLight,
            background = n.at(94), onBackground = n.at(10), surface = n.at(94), onSurface = n.at(10),
            surfaceVariant = nv.at(90), onSurfaceVariant = nv.at(30), outline = nv.at(50), outlineVariant = nv.at(80),
            inverseSurface = n.at(20), inverseOnSurface = n.at(95), inversePrimary = p.at(80), surfaceTint = p.at(40),
            surfaceDim = n.at(87), surfaceBright = n.at(98),
            surfaceContainerLowest = n.at(100), surfaceContainerLow = n.at(100), surfaceContainer = n.at(97),
            surfaceContainerHigh = n.at(94), surfaceContainerHighest = n.at(91),
        )
    }
}

/** The scheme for [accent]; wallpaper colors fall back to the Hyperbox indigo default before Android 12. */
fun colorSchemeFor(accent: ThemeAccent, dark: Boolean, context: Context): ColorScheme = when (accent) {
    ThemeAccent.TEAL -> if (dark) DarkColors else LightColors
    ThemeAccent.BLUE -> accentColorScheme(hue = 265.0, chroma = 48.0, dark = dark)
    ThemeAccent.PURPLE -> accentColorScheme(hue = 305.0, chroma = 48.0, dark = dark)
    ThemeAccent.PINK -> accentColorScheme(hue = 355.0, chroma = 48.0, dark = dark)
    ThemeAccent.GRAPHITE -> accentColorScheme(hue = 250.0, chroma = 8.0, dark = dark)
    ThemeAccent.WALLPAPER -> if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
        if (dark) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
    } else {
        if (dark) DarkColors else LightColors
    }
}

@Composable
fun KShieldTheme(darkTheme: Boolean, accent: ThemeAccent = ThemeAccent.TEAL, content: @Composable () -> Unit) {
    val context = LocalContext.current
    MaterialTheme(
        colorScheme = remember(accent, darkTheme, context) { colorSchemeFor(accent, darkTheme, context) },
        shapes = AppShapes,
        typography = AppTypography,
        content = content,
    )
}

/** True when the current color scheme is dark, whatever the reason (system or user choice). */
val isDarkTheme: Boolean
    @Composable get() = MaterialTheme.colorScheme.surface.luminance() < 0.5f
