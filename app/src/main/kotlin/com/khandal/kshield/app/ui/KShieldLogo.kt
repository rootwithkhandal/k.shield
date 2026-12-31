package com.khandal.kshield.app.ui

import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.addPathNodes
import androidx.compose.ui.unit.dp

/**
 * Minimal geometric shield mark for k.shield (Hyperbox UI aesthetic), matching `art/kshield-icon.svg`.
 */
val KShieldLogo: ImageVector by lazy {
    val shield = addPathNodes(SHIELD_PATH)
    val accent = Brush.linearGradient(
        colors = listOf(Color(0xFF8182FF), Color(0xFFC4CAFF)),
        start = Offset(47f, 58.5f),
        end = Offset(61.5f, 47f),
    )
    ImageVector.Builder("KShieldLogo", 48.dp, 48.dp, viewportWidth = 60f, viewportHeight = 60f)
        .addGroup(translationX = -24f, translationY = -23.5f)
        .addPath(
            pathData = shield,
            fill = SolidColor(Color(0xFF191922)),
            stroke = SolidColor(Color(0xFFF7F7F8)),
            strokeLineWidth = 3.4f,
            strokeLineCap = StrokeCap.Round,
            strokeLineJoin = StrokeJoin.Round,
        )
        .addPath(
            pathData = addPathNodes("M47,53.5 L52,58.5 L61.5,47"),
            stroke = accent,
            strokeLineWidth = 3.8f,
            strokeLineCap = StrokeCap.Round,
            strokeLineJoin = StrokeJoin.Round,
        )
        .addPath(
            pathData = addPathNodes("M54,38.5 m-2,0 a2,2 0 1,0 4,0 a2,2 0 1,0 -4,0"),
            fill = SolidColor(Color(0xFFC4CAFF)),
        )
        .clearGroup()
        .build()
}

private const val SHIELD_PATH =
    "M54,30 L72,36.5 C72,54 66,67.5 54,77 C42,67.5 36,54 36,36.5 Z"
