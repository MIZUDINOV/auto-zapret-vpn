package dev.zvpn.uitest

import android.app.UiAutomation
import android.graphics.Bitmap
import android.graphics.Rect
import android.view.KeyEvent
import androidx.test.uiautomator.By
import androidx.test.uiautomator.BySelector
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.Until

/**
 * Действия в YouTube и то, что мы о нём знаем:
 *  - плитки роликов не видны в дереве доступности; у каждой карточки результата
 *    справа есть кнопка «Меню действий», центр превью — на ~330 px выше неё;
 *  - быстрые свайпы YouTube гасит (900 px → ~230), медленное перетаскивание с
 *    остановкой перед отпусканием двигает список 1:1;
 *  - мини-плеер — в правом нижнем углу, поэтому тянем по x=300;
 *  - заголовок текущего ролика — description= в dumpsys media_session.
 */
internal class YouTube(
    private val dev: UiDevice,
    private val ui: UiAutomation,
    private val sh: Shell,
    private val p: Params,
) {
    // Размеры экрана читаются на каждом обращении: плеер мог развернуться в альбомную.
    val w: Int get() = dev.displayWidth
    val h: Int get() = dev.displayHeight

    /**
     * Портретная ориентация: если плеер ушёл в полноэкранный альбомный режим
     * (живая трансляция, поворот телефона), выходим «назад», пока экран не станет портретным.
     * Возвращает true, если пришлось выходить.
     */
    fun ensurePortrait(): Boolean {
        var fixed = false
        repeat(3) {
            if (dev.displayWidth <= dev.displayHeight) return fixed
            dev.pressBack()
            dev.waitForIdle(1000)
            fixed = true
        }
        return fixed
    }

    private val menu: BySelector = By.pkg(PKG).desc("Меню действий")
    private val touch = Touch(ui)

    /** Касание (как пальцем, ~50 мс). */
    fun tap(x: Int, y: Int) = touch.tap(x, y)

    fun forceStop() = sh.run("am force-stop $PKG")

    fun launch() = sh.run("monkey -p $PKG -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1")

    fun openUrl(url: String) =
        sh.run("am start -a android.intent.action.VIEW -d ${Shell.q(url)} $PKG >/dev/null 2>&1")

    fun openSearch(query: String): Boolean {
        openUrl("https://www.youtube.com/results?search_query=" + java.net.URLEncoder.encode(query, "UTF-8"))
        return waitList(20_000)
    }

    fun waitList(timeoutMs: Long): Boolean {
        if (dev.wait(Until.hasObject(menu), if (p.blindY > 0) minOf(timeoutMs, 4000) else timeoutMs) == true) return true
        if (p.blindY <= 0) return false
        // Вслепую: строка поиска на месте — считаем, что выдача загрузилась.
        dev.waitForIdle(2000)
        return dev.hasObject(By.pkg(PKG).desc("Голосовой поиск"))
    }

    fun pause() {
        dev.pressKeyCode(KeyEvent.KEYCODE_MEDIA_PAUSE)
    }

    fun back() {
        dev.pressBack()
    }

    /** Кнопки «Меню действий» карточек (правый край экрана). */
    fun menuButtons(): List<Rect> =
        dev.findObjects(menu).mapNotNull { o -> runCatching { o.visibleBounds }.getOrNull() }
            .filter { it.left >= w * 5 / 6 }

    /**
     * y центра превью первой карточки, у которой превью целиком в рабочей зоне
     * (ниже строки поиска, выше мини-плеера и нижнего меню); null — таких нет.
     */
    fun cardY(): Int? = menuButtons().map { it.top - p.cardOffset }
        .filter { it >= p.listTop && it <= h - 590 }.minOrNull()
        ?: p.blindY.takeIf { it > 0 && dev.hasObject(By.pkg(PKG).desc("Голосовой поиск")) }

    /**
     * Сдвинуть список вверх на d пикселей: медленно (800 px/с, как `input swipe` 1200 px
     * за 1,5 с) и с остановкой пальца перед отпусканием — без инерции, сдвиг 1:1.
     * Возвращает false, если кнопки карточек не сдвинулись (список не листается).
     */
    fun dragUp(d: Int): Boolean {
        val before = menuButtons().map { it.top }
        var rest = d
        while (rest > 0) {
            val s = minOf(rest, 1200)
            touch.swipe(300, 300 + s, 300, 300, durationMs = s * 5L / 4, holdMs = 100)
            rest -= s
        }
        dev.waitForIdle(1000)
        return before.isEmpty() || menuButtons().map { it.top } != before
    }

    /** Быстрый свайп вверх (следующий Shorts): ~120 мс, с инерцией. */
    fun flingUp() {
        touch.swipe(w / 2, 1600, w / 2, 500, durationMs = 120)
    }

    /** Найти и нажать вкладку Shorts в нижнем меню. */
    fun openShortsTab(): Boolean {
        val tab = dev.wait(Until.findObject(By.pkg(PKG).text("Shorts")), 20_000)
            ?: dev.wait(Until.findObject(By.pkg(PKG).desc("Shorts")), 3_000)
            ?: return false
        tab.click()
        return true
    }

    /** Заголовок текущего ролика из media_session (пусто — нет сведений). */
    fun title(): String {
        val out = sh.run("dumpsys media_session")
        val i = out.indexOf("package=$PKG")
        if (i < 0) return ""
        val tail = out.substring(i).lineSequence().take(30).firstOrNull { "description=" in it } ?: return ""
        // «название, автор, описание»; пустые поля — «null».
        val t = tail.substringAfter("description=").trim().replace(Regex("""(,\s*null)+$"""), "")
        return if (t.startsWith("null")) "" else t.take(80)
    }

    /** Заголовок, дождавшись смены с prev (метаданные обновляются с задержкой). */
    fun titleAfter(prev: String, waitMs: Long = 2000): String {
        val end = System.currentTimeMillis() + waitMs
        var t = title()
        while (t == prev && System.currentTimeMillis() < end) {
            Thread.sleep(200)
            t = title()
        }
        return t
    }

    /**
     * x бегунка шкалы, если управление плеера показано: красный круг бегунка в строке
     * thumbRow снимка экрана (R>180, G<90, B<90); скрыто — красного там нет, null.
     */
    fun thumbX(): Int? {
        var bmp = ui.takeScreenshot() ?: return null
        if (bmp.config == Bitmap.Config.HARDWARE) bmp = bmp.copy(Bitmap.Config.ARGB_8888, false)
        if (p.thumbRow >= bmp.height) return null
        val px = IntArray(bmp.width)
        bmp.getPixels(px, 0, bmp.width, 0, p.thumbRow, bmp.width, 1)
        bmp.recycle()
        var s = 0L
        var n = 0
        for (x in px.indices) {
            val c = px[x]
            if ((c shr 16 and 0xff) > 180 && (c shr 8 and 0xff) < 90 && (c and 0xff) < 90) {
                s += x; n++
            }
        }
        return if (n > 5) (s / n).toInt() else null
    }

    /** Показать управление плеера (тап в стороне от кнопки паузы) и найти бегунок. */
    fun findThumb(): Int? {
        thumbX()?.let { return it }
        repeat(2) {
            touch.tap(300, 300)
            Thread.sleep(600) // анимация появления управления
            thumbX()?.let { return it }
        }
        return null
    }

    /** Перетащить бегунок с fromX на toX по шкале (300 мс, как в ytui.sh). */
    fun dragThumb(fromX: Int, toX: Int) {
        touch.swipe(fromX, p.barY, toX, p.barY, durationMs = 300)
    }

    companion object {
        const val PKG = "com.google.android.youtube"
    }
}
