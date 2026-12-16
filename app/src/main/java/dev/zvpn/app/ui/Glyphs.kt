package dev.zvpn.app.ui

import androidx.compose.foundation.Canvas
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap

/** Плюс без зависимости от библиотеки иконок (в пару к [Chevron]). */
@Composable
internal fun PlusGlyph(modifier: Modifier, color: Color) {
    Canvas(modifier) {
        val w = size.width
        val h = size.height
        val stroke = w * 0.11f
        drawLine(color, Offset(w * 0.5f, h * 0.22f), Offset(w * 0.5f, h * 0.78f), stroke, StrokeCap.Round)
        drawLine(color, Offset(w * 0.22f, h * 0.5f), Offset(w * 0.78f, h * 0.5f), stroke, StrokeCap.Round)
    }
}

/** Три точки «ещё» (меню действий). */
@Composable
internal fun MoreGlyph(modifier: Modifier, color: Color) {
    Canvas(modifier) {
        val r = size.width * 0.085f
        listOf(0.25f, 0.5f, 0.75f).forEach { y -> drawCircle(color, r, Offset(size.width * 0.5f, size.height * y)) }
    }
}
