package dev.zvpn.uitest

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.Configurator
import androidx.test.uiautomator.UiDevice
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith
import java.util.Locale

/**
 * Замеры YouTube «как пользователь»: от тапа/свайпа (для перемотки — от выбора
 * позиции, onSeeking) до реального начала воспроизведения (playbackStartSystemTimeMs
 * плеера YouTube). Порт tools/measure/phone/ytui.sh + abwatch.sh на UI Automator.
 *
 * Запуск — uitest/scripts/run_ui.py (параметры — в Params). Тестовый APK
 * инструментирует сам себя: dev.zvpn не трогается, VPN продолжает работать.
 * Правки ядра для армов, метки и счётчики — через отладочный приёмник ZVPN.
 */
@RunWith(AndroidJUnit4::class)
class YtMeasureTest {

    private val instr = InstrumentationRegistry.getInstrumentation()
    private val p = Params(InstrumentationRegistry.getArguments())

    init {
        // Пока играет видео, интерфейс YouTube не «затихает»: без этого каждый поиск
        // элементов ждал бы простоя до 10 с.
        Configurator.getInstance().apply {
            waitForIdleTimeout = 1000
            actionAcknowledgmentTimeout = 500
        }
    }

    private val dev = UiDevice.getInstance(instr)
    private val ui = instr.getUiAutomation(Configurator.getInstance().uiAutomationFlags)
    private val sh = Shell(ui)
    private val log = YtLog(sh)
    private val plog = PlayerLog(sh)
    private val yt = YouTube(dev, ui, sh, p)
    private val rec = Recorder(instr, sh, p)

    /** Попытка: засчитана, не засчитана (повтор/сбой инструмента) или серию не продолжить. */
    private sealed interface Outcome {
        data object Counted : Outcome
        data object NotCounted : Outcome
        data class Abort(val why: String) : Outcome
    }

    private class Ctx(val arm: String, val i: Int, val block: Int, val net: String)

    private interface Scenario {
        /** Подготовка перед блоком; строка — причина, по которой продолжать нельзя. */
        fun prepare(b: Params.Block): String?
        fun attempt(c: Ctx): Outcome
    }

    /** Настройки поворота экрана пользователя: автоповорот (0/1) и зафиксированная ориентация. */
    private fun savedRotation(): Pair<String, String> = Pair(
        dev.executeShellCommand("settings get system accelerometer_rotation").trim(),
        dev.executeShellCommand("settings get system user_rotation").trim(),
    )

    private fun restoreRotation(saved: Pair<String, String>) {
        val (auto, user) = saved
        runCatching {
            if (user.toIntOrNull() != null) dev.executeShellCommand("settings put system user_rotation $user")
            if (auto.toIntOrNull() != null) dev.executeShellCommand("settings put system accelerometer_rotation $auto")
        }
    }

    @Test
    fun measure() {
        val scen: Scenario = when (p.mode) {
            "video" -> TapScenario("video")
            "related" -> TapScenario("related")
            "next" -> NextScenario()
            "shorts" -> ShortsScenario()
            "seek" -> SeekScenario()
            else -> { fail("mode: video|next|shorts|seek|related, а не «${p.mode}»"); return }
        }
        rec.info("серия ${rec.run}: $p; CSV ${rec.path}")
        val idx = mutableMapOf<String, Int>()
        var aborted: String? = null
        // На время серии — только портрет (авто-поворот телефона и полноэкранный плеер ломают геометрию).
        // Настройки поворота пользователя запоминаем и в finally возвращаем как были: unfreezeRotation()
        // включил бы автоповорот, даже если он был выключен.
        val rotation = savedRotation()
        runCatching { dev.setOrientationPortrait() }
        try {
            blocks@ for (b in p.schedule()) {
                if (b.overrides != null) sh.overrides(b.overrides)
                if (p.forgetNodes) sh.forgetNodes()
                sh.mark("замер ${p.label} блок ${b.k} ${b.arm} начало")
                sh.stats()
                val net = sh.network()
                rec.info("блок ${b.k} арм ${b.arm}: ${b.count} попыток, сеть $net")
                scen.prepare(b)?.let { aborted = it; break@blocks }
                var done = 0
                var misses = 0
                while (done < b.count) {
                    val i = (idx[b.arm] ?: 0) + 1
                    when (val r = scen.attempt(Ctx(b.arm, i, b.k, net))) {
                        Outcome.Counted -> { done++; idx[b.arm] = i; misses = 0 }
                        Outcome.NotCounted -> if (++misses > 15) {
                            aborted = "подряд $misses незасчитанных попыток"; break@blocks
                        }
                        is Outcome.Abort -> { aborted = r.why; break@blocks }
                    }
                }
                sh.stats()
                sh.mark("замер ${p.label} блок ${b.k} ${b.arm} конец")
            }
        } finally {
            if (p.withArms) sh.overrides(p.finalOverrides)
            yt.pause()
            restoreRotation(rotation)
        }
        aborted?.let {
            rec.info("серия прервана: $it")
            sh.mark("замер ${p.label} прервана: $it")
            fail(it)
        }
        rec.info("серия ${rec.run} закончена: ${idx.entries.joinToString { "${it.key}=${it.value}" }}")
    }

    private fun row(c: Ctx, i: String, ms: Long?, role: String, title: String, note: String, player: String = "") =
        rec.row(c.arm, p.mode, i, ms, role, title, c.net, note, c.block, player)

    /**
     * События плеера от начала отсчёта до старта (или до таймаута) — читаются уже
     * после замера, на отсчёт не влияют.
     */
    private fun player(t0: Long, st: YtLog.Start): String =
        runCatching { plog.summary(t0, t0 + (st.ms ?: p.timeoutMs) + 300) }.getOrDefault("")

    private fun note(vararg parts: String) = parts.filter { it.isNotEmpty() }.joinToString("; ")

    private fun markAttempt(c: Ctx, extra: String = "") =
        sh.mark("замер ${p.label} ${c.arm} ${p.mode} ${c.i}$extra")

    /** Тапы по карточкам: результаты поиска (video) или похожие под плеером (related). */
    private inner class TapScenario(private val kind: String) : Scenario {
        private var query: String? = null
        private val seen = mutableSetOf<String>()
        private var lastTitle = ""
        private var started = false

        override fun prepare(b: Params.Block): String? {
            if (kind == "related") {
                if (started) return null
                started = true
                // Под открытым плеером — список похожих: листаем страницу ролика.
                if (p.str("query") != null) {
                    if (!yt.openSearch(p.queries[0])) return "нет результатов поиска"
                    val y = yt.cardY() ?: return "нет карточек на экране"
                    val t = System.currentTimeMillis()
                    yt.tap(yt.w / 2, y)
                    log.waitStart(t, 20_000)
                    lastTitle = yt.titleAfter("")
                    seen += lastTitle
                } else {
                    // Без поиска: открыть стартовый ролик по ссылке, дальше — цепочка похожих.
                    val t = System.currentTimeMillis()
                    yt.openUrl("https://www.youtube.com/watch?v=${p.videoId}")
                    log.waitStart(t, 20_000)
                    lastTitle = yt.titleAfter("")
                    seen += lastTitle
                }
                yt.pause()
                yt.dragUp(700)
                return null
            }
            val q = p.queries[b.cycle % p.queries.size]
            if (q == query) return null
            query = q
            return if (yt.openSearch(q)) null else "нет результатов поиска «$q»"
        }

        private var misses = 0
        private var reopen = 0

        override fun attempt(c: Ctx): Outcome {
            yt.pause()
            if (yt.ensurePortrait()) rec.info("плеер был в альбомной ориентации — вышел назад")
            val y = yt.cardY()
            if (y == null) {
                misses++
                if (misses > 12) return Outcome.Abort("нет карточек на экране")
                if (kind == "video" && misses % 3 == 0) {
                    // Список не листается или пуст — новый случайный запрос вместо обрыва серии.
                    val q = p.queries[(reopen++ + 1) % p.queries.size]
                    rec.info("карточек нет — новый поиск «$q»")
                    query = q
                    yt.openSearch(q)
                } else {
                    yt.dragUp(600)
                }
                return Outcome.NotCounted
            }
            misses = 0
            val listBefore = yt.menuButtons().map { it.top }
            markAttempt(c)
            val t0 = System.currentTimeMillis()
            yt.tap(yt.w / 2, y)
            val st = log.waitStart(t0, p.timeoutMs)
            if (st.ms == null && !st.prepared && yt.menuButtons().map { it.top } == listBefore) {
                // Список на месте, плеер ничего не готовил — тап не открыл ролик.
                row(c, "сбой", null, "-", "", "тап не открыл ролик")
                yt.dragUp(300)
                return Outcome.NotCounted
            }
            val title = yt.titleAfter(lastTitle)
            val pl = player(t0, st)
            val repeat = st.ms != null && title.isNotEmpty() && title in seen
            if (repeat) {
                // Тот же ролик ещё раз (прокрутка не сдвинула список): не считаем.
                row(c, "повтор", st.ms, st.role, title, st.note(), pl)
            } else {
                if (title.isNotEmpty()) seen += title
                row(c, c.i.toString(), st.ms, st.role, title, note(if (st.ms == null) "таймаут" else "", st.note()), pl)
                Thread.sleep(p.holdMs) // ролик реально идёт
            }
            lastTitle = title
            if (kind == "related") {
                // Открылась новая страница ролика (вверху): листаем к её похожим.
                yt.pause()
                yt.dragUp(700)
                return if (repeat) Outcome.NotCounted else Outcome.Counted
            }
            yt.back()
            yt.waitList(5000)
            yt.pause()
            // К следующей карточке: открытую (кнопка меню на y+cardOffset) — под строку поиска.
            if (!yt.dragUp(y + p.cardOffset - 150)) yt.dragUp(y + p.cardOffset - 150)
            return if (repeat) Outcome.NotCounted else Outcome.Counted
        }
    }

    /**
     * Случайные ролики подряд: кнопка «следующее видео» в плеере (как пользователь листает
     * рекомендации). Старт — один ролик по ссылке, дальше только «следующее», без поиска.
     * Кнопки плеера нет в дереве доступности — координаты (-e nextX/nextY), по умолчанию
     * для 1080×2340 в портрете: плеер [0,80][1080,688], «следующее» ≈ (780,384).
     */
    private inner class NextScenario : Scenario {
        private var started = false
        private val seen = mutableSetOf<String>()
        private var lastTitle = ""
        private var misses = 0

        override fun prepare(b: Params.Block): String? {
            if (started) return null
            started = true
            val t = System.currentTimeMillis()
            yt.openUrl("https://www.youtube.com/watch?v=${p.videoId}")
            log.waitStart(t, 20_000)
            lastTitle = yt.titleAfter("")
            if (lastTitle.isNotEmpty()) seen += lastTitle
            Thread.sleep(4000) // управление плеера прячется
            return null
        }

        override fun attempt(c: Ctx): Outcome {
            if (yt.ensurePortrait()) rec.info("плеер был в альбомной ориентации — вышел назад")
            yt.tap(yt.w / 2, p.int("playerTapY", 230)) // показать управление
            Thread.sleep(600)
            markAttempt(c)
            val t0 = System.currentTimeMillis()
            yt.tap(p.int("nextX", 780), p.int("nextY", 384))
            val st = log.waitStart(t0, p.timeoutMs)
            if (st.ms == null && !st.prepared) {
                // Плеер ничего не готовил — нажатие не попало в «следующее» (управление было скрыто).
                row(c, "сбой", null, "-", "", "«следующее» не сработало")
                if (++misses > 5) return Outcome.Abort("кнопка «следующее» не срабатывает")
                Thread.sleep(3500) // дать управлению спрятаться
                return Outcome.NotCounted
            }
            misses = 0
            val title = yt.titleAfter(lastTitle)
            val pl = player(t0, st)
            val repeat = st.ms != null && title.isNotEmpty() && title in seen
            if (repeat) {
                row(c, "повтор", st.ms, st.role, title, st.note(), pl)
            } else {
                if (title.isNotEmpty()) seen += title
                row(c, c.i.toString(), st.ms, st.role, title, note(if (st.ms == null) "таймаут" else "", st.note()), pl)
            }
            lastTitle = title
            Thread.sleep(p.holdMs) // ролик реально идёт, управление прячется
            return if (repeat) Outcome.NotCounted else Outcome.Counted
        }
    }

    /** Свайп к следующему Shorts. */
    private inner class ShortsScenario : Scenario {
        private var started = false
        private val seen = mutableSetOf<String>()

        override fun prepare(b: Params.Block): String? {
            if (started) return null
            started = true
            // С чистого запуска: мини-плеер мешает вкладке Shorts.
            yt.forceStop()
            yt.launch()
            if (!yt.openShortsTab()) return "не нашлась вкладка Shorts"
            val t = System.currentTimeMillis()
            log.waitStart(t, 20_000)
            yt.titleAfter("").takeIf { it.isNotEmpty() }?.let { seen += it }
            Thread.sleep(2000)
            return null
        }

        override fun attempt(c: Ctx): Outcome {
            val before = yt.title()
            markAttempt(c)
            val t0 = System.currentTimeMillis()
            yt.flingUp()
            val gesture = "жест ${System.currentTimeMillis() - t0} мс"
            // Только новый ролик (onPreparing после свайпа): повтор по кругу текущего не в счёт.
            val st = log.waitStart(t0, p.timeoutMs)
            if (st.ms == null && !st.prepared) {
                row(c, "сбой", null, "-", "", note("свайп не сменил ролик", st.note()))
                return Outcome.NotCounted
            }
            // У Shorts в media_session обычно нет заголовка — тогда пусто.
            val title = yt.titleAfter(before, if (before.isEmpty()) 0 else 2000)
            val pl = player(t0, st)
            if (title.isNotEmpty() && title in seen) {
                row(c, "повтор", st.ms, st.role, title, st.note(), pl)
                Thread.sleep(1000)
                return Outcome.NotCounted
            }
            if (title.isNotEmpty()) seen += title
            row(c, c.i.toString(), st.ms, st.role, title, note(if (st.ms == null) "таймаут" else "", gesture, st.note()), pl)
            Thread.sleep(p.holdMs)
            return Outcome.Counted
        }
    }

    /** Перемотка ползунком на незагруженный участок длинного ролика. */
    private inner class SeekScenario : Scenario {
        private var started = false
        private var title = ""
        private var k = 0

        // Позиции в % шкалы вразброс, чтобы не попадать в уже загруженное.
        private val fractions = listOf(62, 25, 81, 43, 93, 12, 70, 35, 55, 88, 18, 76, 48, 97, 30, 66, 8, 85, 40, 58, 22, 90, 52)

        private fun nextFraction(): Int {
            val f = if (k < fractions.size) fractions[k] else (fractions[k % fractions.size] + 4 * (k / fractions.size)) % 96 + 2
            k++
            return f
        }

        override fun prepare(b: Params.Block): String? {
            if (started) return null
            started = true
            yt.forceStop()
            yt.openUrl("https://www.youtube.com/watch?v=${p.videoId}")
            val t = System.currentTimeMillis()
            // Возможная реклама: ждём старта самого ролика (PRIMARY).
            if (log.waitStart(t, 60_000).ms == null) return "ролик ${p.videoId} не запустился за 60 с"
            title = yt.titleAfter("")
            Thread.sleep(5000)
            return null
        }

        override fun attempt(c: Ctx): Outcome {
            val f = nextFraction()
            val x = 20 + f * (yt.w - 40) / 100
            // Тянуть надо бегунок: касание шкалы у роликов с главами открывает «Эпизоды».
            val tx = yt.findThumb()
            if (tx == null) {
                row(c, "сбой", null, "-", title, "не видно шкалы ($f%)")
                Thread.sleep(3000)
                return Outcome.NotCounted
            }
            markAttempt(c, " $f%")
            val tg = System.currentTimeMillis()
            yt.dragThumb(tx, x)
            val sk = log.waitSeeking(tg, 3000)
            if (sk == null) {
                row(c, "сбой", null, "-", title, "перемотка не сработала ($f%)")
                Thread.sleep(2000)
                return Outcome.NotCounted
            }
            // Перемотка — в том же ролике, нового onPreparing нет.
            val st = log.waitStart(sk.t, p.timeoutMs, fresh = false)
            val pos = String.format(Locale.ROOT, "%d:%02d", sk.positionMs / 60000, sk.positionMs / 1000 % 60)
            row(c, c.i.toString(), st.ms, st.role, title, note("$f% $pos", if (st.ms == null) "таймаут" else "", st.note()), player(sk.t, st))
            Thread.sleep(p.holdMs) // играет и прячет управление
            return Outcome.Counted
        }
    }
}
