package com.projectlethe.app.ui.theme

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

val LetheBg = Color(0xFF05090F)
val LetheSurface = Color(0xFF0D1522)
val LetheSurfaceHigh = Color(0xFF142033)
val LetheSurfaceHighest = Color(0xFF1A2A40)
val LetheOutline = Color(0xFF26384E)
val LetheTeal = Color(0xFF5EEAD4)
val LetheBlue = Color(0xFF93BBFF)
val LetheAmber = Color(0xFFF6C667)
val LetheRose = Color(0xFFFB7185)
val LetheViolet = Color(0xFFB9A5FF)
val LetheText = Color(0xFFEAF0F8)
val LetheMuted = Color(0xFF97A8BC)
val LetheOnTeal = Color(0xFF04211D)

private val LetheColorScheme = darkColorScheme(
    primary = LetheTeal,
    onPrimary = LetheOnTeal,
    primaryContainer = Color(0xFF0E3D37),
    onPrimaryContainer = Color(0xFFB6FFF4),
    secondary = LetheBlue,
    onSecondary = Color(0xFF0A1D3A),
    secondaryContainer = Color(0xFF162E4E),
    onSecondaryContainer = Color(0xFFD5E3FF),
    tertiary = LetheAmber,
    onTertiary = Color(0xFF2A1A00),
    tertiaryContainer = Color(0xFF3D2C08),
    onTertiaryContainer = Color(0xFFFFE2A8),
    background = LetheBg,
    onBackground = LetheText,
    surface = LetheSurface,
    onSurface = LetheText,
    surfaceVariant = LetheSurfaceHigh,
    onSurfaceVariant = LetheMuted,
    surfaceTint = LetheTeal,
    outline = LetheOutline,
    outlineVariant = Color(0xFF1C2C40),
    error = LetheRose,
    onError = Color(0xFF2A050A),
    errorContainer = Color(0xFF4A121D),
    onErrorContainer = Color(0xFFFFD9DE),
    scrim = Color(0xCC000000)
)

private val LetheTypography = Typography(
    displayLarge = TextStyle(
        fontFamily = FontFamily.Serif, fontWeight = FontWeight.Normal,
        fontSize = 44.sp, lineHeight = 48.sp, letterSpacing = (-0.8).sp
    ),
    displaySmall = TextStyle(
        fontFamily = FontFamily.Serif, fontWeight = FontWeight.Normal,
        fontSize = 34.sp, lineHeight = 39.sp, letterSpacing = (-0.5).sp
    ),
    headlineMedium = TextStyle(
        fontFamily = FontFamily.Serif, fontWeight = FontWeight.Normal,
        fontSize = 27.sp, lineHeight = 33.sp, letterSpacing = (-0.3).sp
    ),
    headlineSmall = TextStyle(
        fontFamily = FontFamily.Serif, fontWeight = FontWeight.Normal,
        fontSize = 22.sp, lineHeight = 28.sp
    ),
    titleLarge = TextStyle(
        fontFamily = FontFamily.SansSerif, fontWeight = FontWeight.SemiBold,
        fontSize = 20.sp, lineHeight = 26.sp
    ),
    titleMedium = TextStyle(
        fontFamily = FontFamily.SansSerif, fontWeight = FontWeight.SemiBold,
        fontSize = 16.sp, lineHeight = 22.sp
    ),
    titleSmall = TextStyle(
        fontFamily = FontFamily.SansSerif, fontWeight = FontWeight.SemiBold,
        fontSize = 14.sp, lineHeight = 19.sp, letterSpacing = 0.1.sp
    ),
    bodyLarge = TextStyle(
        fontFamily = FontFamily.SansSerif, fontWeight = FontWeight.Normal,
        fontSize = 16.sp, lineHeight = 24.sp
    ),
    bodyMedium = TextStyle(
        fontFamily = FontFamily.SansSerif, fontWeight = FontWeight.Normal,
        fontSize = 14.sp, lineHeight = 21.sp
    ),
    bodySmall = TextStyle(
        fontFamily = FontFamily.SansSerif, fontWeight = FontWeight.Normal,
        fontSize = 12.sp, lineHeight = 18.sp
    ),
    labelLarge = TextStyle(
        fontFamily = FontFamily.SansSerif, fontWeight = FontWeight.SemiBold,
        fontSize = 14.sp, lineHeight = 19.sp, letterSpacing = 0.1.sp
    ),
    labelMedium = TextStyle(
        fontFamily = FontFamily.SansSerif, fontWeight = FontWeight.Medium,
        fontSize = 12.sp, lineHeight = 16.sp, letterSpacing = 0.3.sp
    ),
    labelSmall = TextStyle(
        fontFamily = FontFamily.SansSerif, fontWeight = FontWeight.SemiBold,
        fontSize = 11.sp, lineHeight = 14.sp, letterSpacing = 1.2.sp
    )
)

private val LetheShapes = Shapes(
    extraSmall = RoundedCornerShape(8.dp),
    small = RoundedCornerShape(12.dp),
    medium = RoundedCornerShape(18.dp),
    large = RoundedCornerShape(24.dp),
    extraLarge = RoundedCornerShape(28.dp)
)

@Composable
fun LetheTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = LetheColorScheme,
        typography = LetheTypography,
        shapes = LetheShapes,
        content = content
    )
}

