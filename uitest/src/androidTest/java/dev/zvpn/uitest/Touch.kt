package dev.zvpn.uitest

import android.app.UiAutomation
import android.graphics.Point
import android.os.SystemClock
import android.view.InputDevice
import android.view.MotionEvent

/**
 * Жесты с точным временем. UiDevice.swipe/click вводят каждое событие синхронно
 * (~34 мс на шаг на этом телефоне): «быстрый» свайп из 24 шагов длится 0,8 с, а
 * медленный сдвиг списка — секунды. Здесь события вводятся без ожидания, по
 * расписанию от времени касания, как это делает `input swipe`.
 */
internal class Touch(private val ui: UiAutomation) {

    /**
     * Провести пальцем по точкам за durationMs (равномерно по длине пути), затем
     * держать holdMs неподвижно (без инерции: VelocityTracker считает палец
     * остановившимся через 40 мс) и отпустить.
     */
    fun path(points: List<Point>, durationMs: Long, holdMs: Long = 0) {
        require(points.size >= 2)
        val seg = points.zipWithNext { a, b -> Math.hypot((b.x - a.x).toDouble(), (b.y - a.y).toDouble()) }
        val total = seg.sum().coerceAtLeast(1.0)
        val down = SystemClock.uptimeMillis()
        send(down, down, MotionEvent.ACTION_DOWN, points[0].x.toFloat(), points[0].y.toFloat())
        var t = STEP_MS
        while (t < durationMs) {
            val (x, y) = at(points, seg, total * t / durationMs)
            sleepUntil(down + t)
            send(down, down + t, MotionEvent.ACTION_MOVE, x, y)
            t += STEP_MS
        }
        val end = points.last()
        sleepUntil(down + durationMs)
        send(down, down + durationMs, MotionEvent.ACTION_MOVE, end.x.toFloat(), end.y.toFloat())
        var h = STEP_MS
        while (h <= holdMs) {
            sleepUntil(down + durationMs + h)
            send(down, down + durationMs + h, MotionEvent.ACTION_MOVE, end.x.toFloat(), end.y.toFloat())
            h += STEP_MS
        }
        val up = down + durationMs + holdMs
        sleepUntil(up)
        send(down, up, MotionEvent.ACTION_UP, end.x.toFloat(), end.y.toFloat(), sync = true)
    }

    fun swipe(x0: Int, y0: Int, x1: Int, y1: Int, durationMs: Long, holdMs: Long = 0) =
        path(listOf(Point(x0, y0), Point(x1, y1)), durationMs, holdMs)

    /** Короткое касание (pressMs между касанием и отпусканием). */
    fun tap(x: Int, y: Int, pressMs: Long = 50) {
        val down = SystemClock.uptimeMillis()
        send(down, down, MotionEvent.ACTION_DOWN, x.toFloat(), y.toFloat())
        sleepUntil(down + pressMs)
        send(down, down + pressMs, MotionEvent.ACTION_UP, x.toFloat(), y.toFloat(), sync = true)
    }

    private fun at(points: List<Point>, seg: List<Double>, dist: Double): Pair<Float, Float> {
        var d = dist
        for (i in seg.indices) {
            if (d <= seg[i] || i == seg.lastIndex) {
                val f = if (seg[i] == 0.0) 1.0 else (d / seg[i]).coerceIn(0.0, 1.0)
                val a = points[i]
                val b = points[i + 1]
                return Pair((a.x + (b.x - a.x) * f).toFloat(), (a.y + (b.y - a.y) * f).toFloat())
            }
            d -= seg[i]
        }
        val p = points.last()
        return Pair(p.x.toFloat(), p.y.toFloat())
    }

    private fun send(down: Long, time: Long, action: Int, x: Float, y: Float, sync: Boolean = false) {
        val ev = MotionEvent.obtain(down, time, action, x, y, 0)
        ev.source = InputDevice.SOURCE_TOUCHSCREEN
        ui.injectInputEvent(ev, sync)
        ev.recycle()
    }

    private fun sleepUntil(t: Long) {
        val d = t - SystemClock.uptimeMillis()
        if (d > 0) SystemClock.sleep(d)
    }

    companion object {
        private const val STEP_MS = 8L
    }
}
