package dev.zvpn.app.ui

import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.animate
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.Orientation
import androidx.compose.foundation.gestures.draggable
import androidx.compose.foundation.gestures.rememberDraggableState
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.LoadingIndicator
import androidx.compose.material3.MaterialShapes
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.toShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.onClick
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import kotlin.math.roundToInt

private val TrackHeight = 76.dp
private val ThumbSize = 64.dp
private val ThumbPadding = 6.dp

/**
 * Слайдер включения VPN: потянуть ползунок вправо — подключить, влево — отключить.
 * Случайное касание ничего не включает, нужен осознанный свайп дальше 70 % пути.
 *
 * Пока система показывает диалог согласия на VPN, ползунок остаётся в запрошенном
 * положении ([pending]); затем возвращается к реальному состоянию: при смене
 * [settleKey] (статуса) или при возврате в приложение.
 */
@Composable
fun PowerSlider(
    checked: Boolean,
    loading: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    modifier: Modifier = Modifier,
    settleKey: Any? = null,
) {
    val colors = MaterialTheme.colorScheme
    val spatial = MaterialTheme.motionScheme.defaultSpatialSpec<Float>()
    val fastSpatial = MaterialTheme.motionScheme.fastSpatialSpec<Float>()
    val haptics = LocalHapticFeedback.current

    var pending by remember { mutableStateOf<Boolean?>(null) }
    LaunchedEffect(settleKey) { pending = null }
    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) { pending = null }
    val target = pending ?: checked

    var frac by remember { mutableFloatStateOf(if (checked) 1f else 0f) }
    var dragging by remember { mutableStateOf(false) }
    LaunchedEffect(target, dragging) {
        if (!dragging) animate(frac, if (target) 1f else 0f, animationSpec = spatial) { v, _ -> frac = v }
    }

    fun commit(on: Boolean) {
        haptics.performHapticFeedback(if (on) HapticFeedbackType.ToggleOn else HapticFeedbackType.ToggleOff)
        pending = on
        onCheckedChange(on)
    }

    val label = when {
        loading -> "Подключение…"
        frac < 0.5f -> "Сдвиньте, чтобы подключить"
        else -> "Сдвиньте, чтобы отключить"
    }

    BoxWithConstraints(
        modifier
            .fillMaxWidth()
            .height(TrackHeight)
            .clip(CircleShape)
            .background(lerp(colors.surfaceContainerHighest, colors.primaryContainer, frac))
            .semantics {
                role = Role.Switch
                stateDescription = if (target) "Подключено" else "Отключено"
                onClick(if (target) "Отключить" else "Подключить") { commit(!target); true }
            },
    ) {
        val maxPx = with(LocalDensity.current) { (maxWidth - ThumbSize - ThumbPadding * 2).toPx() }
            .coerceAtLeast(1f)

        // Подпись по центру свободной части дорожки, тает по мере движения ползунка.
        val labelAlpha = if (frac < 0.5f) 1f - frac * 2f else (frac - 0.5f) * 2f
        Text(
            text = label,
            style = MaterialTheme.typography.titleMedium,
            color = if (frac < 0.5f) colors.onSurfaceVariant else colors.onPrimaryContainer,
            textAlign = TextAlign.Center,
            modifier = Modifier
                .align(Alignment.Center)
                .padding(
                    start = if (frac < 0.5f) ThumbSize + ThumbPadding else 24.dp,
                    end = if (frac < 0.5f) 24.dp else ThumbSize + ThumbPadding,
                )
                .graphicsLayer { alpha = if (loading) 1f else labelAlpha.coerceIn(0f, 1f) },
        )

        val thumbScale by animateFloatAsState(if (dragging) 1.1f else 1f, fastSpatial, label = "thumbScale")
        Box(
            Modifier
                .padding(ThumbPadding)
                .offset { IntOffset((frac * maxPx).roundToInt(), 0) }
                .size(ThumbSize)
                .graphicsLayer {
                    scaleX = thumbScale
                    scaleY = thumbScale
                },
            contentAlignment = Alignment.Center,
        ) {
            ThumbBackground(connected = checked && !loading, color = colors.primary)
            when {
                loading -> LoadingIndicator(Modifier.size(44.dp), color = colors.onPrimary)
                else -> Chevron(Modifier.size(28.dp), colors.onPrimary, pointsLeft = frac >= 0.5f)
            }
        }

        // Жест ловится на всей дорожке: тянуть можно, не попадая точно в ползунок.
        Box(
            Modifier
                .matchParentSize()
                .draggable(
                    state = rememberDraggableState { delta -> frac = (frac + delta / maxPx).coerceIn(0f, 1f) },
                    orientation = Orientation.Horizontal,
                    enabled = !loading,
                    onDragStarted = { dragging = true },
                    onDragStopped = {
                        val on = if (target) frac > 0.3f else frac >= 0.7f
                        if (on != target) commit(on)
                        dragging = false
                    },
                ),
        )
    }
}

/** Круг в выключенном состоянии; «печенье» Material Expressive, медленно вращающееся, когда VPN работает. */
@Composable
private fun ThumbBackground(connected: Boolean, color: Color) {
    if (connected) {
        val rotation by rememberInfiniteTransition(label = "thumbSpin").animateFloat(
            initialValue = 0f,
            targetValue = 360f,
            animationSpec = infiniteRepeatable(tween(durationMillis = 16_000, easing = LinearEasing)),
            label = "thumbRotation",
        )
        val cookie = MaterialShapes.Cookie9Sided.toShape()
        Box(
            Modifier
                .fillMaxSize()
                .graphicsLayer { rotationZ = rotation }
                .clip(cookie)
                .background(color),
        )
    } else {
        Box(
            Modifier
                .fillMaxSize()
                .clip(CircleShape)
                .background(color),
        )
    }
}

/** Шеврон без зависимости от библиотеки иконок. */
@Composable
internal fun Chevron(modifier: Modifier, color: Color, pointsLeft: Boolean = false) {
    Canvas(modifier) {
        val w = size.width
        val h = size.height
        val path = Path().apply {
            if (pointsLeft) {
                moveTo(w * 0.62f, h * 0.22f); lineTo(w * 0.34f, h * 0.5f); lineTo(w * 0.62f, h * 0.78f)
            } else {
                moveTo(w * 0.38f, h * 0.22f); lineTo(w * 0.66f, h * 0.5f); lineTo(w * 0.38f, h * 0.78f)
            }
        }
        drawPath(path, color, style = Stroke(width = w * 0.11f, cap = StrokeCap.Round, join = StrokeJoin.Round))
    }
}
