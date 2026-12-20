package com.example.ui.theme

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp

private val NetShieldColorScheme = darkColorScheme(
    primary = CyberEmerald,
    onPrimary = TextOnAccent,
    primaryContainer = CyberEmeraldDim,
    onPrimaryContainer = CyberEmeraldSoft,
    secondary = CyberCyan,
    onSecondary = TextOnAccent,
    secondaryContainer = CyberCyanDim,
    onSecondaryContainer = CyberCyanSoft,
    tertiary = CyberAmber,
    onTertiary = TextOnAccent,
    tertiaryContainer = CyberAmberDim,
    onTertiaryContainer = CyberAmber,
    error = CyberCrimson,
    onError = TextPrimary,
    errorContainer = CyberCrimsonDim,
    onErrorContainer = CyberCrimson,
    background = ObsidianBg,
    onBackground = TextPrimary,
    surface = SlateSurface,
    onSurface = TextPrimary,
    surfaceVariant = SlateSurfaceElevated,
    onSurfaceVariant = TextSecondary,
    surfaceContainerLowest = ObsidianBg,
    surfaceContainerLow = SlateSurface,
    surfaceContainer = SlateSurfaceElevated,
    surfaceContainerHigh = SlateSurfaceHigh,
    surfaceContainerHighest = SlateSurfaceHigh,
    outline = SlateOutline,
    outlineVariant = SlateOutlineSubtle
)

val NetShieldShapes = Shapes(
    small = RoundedCornerShape(10.dp),
    medium = RoundedCornerShape(16.dp),
    large = RoundedCornerShape(22.dp),
    extraLarge = RoundedCornerShape(28.dp)
)

@Composable
fun NetShieldTheme(
    content: @Composable () -> Unit
) {
    CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Rtl) {
        MaterialTheme(
            colorScheme = NetShieldColorScheme,
            typography = NetShieldTypography,
            shapes = NetShieldShapes,
            content = content
        )
    }
}
