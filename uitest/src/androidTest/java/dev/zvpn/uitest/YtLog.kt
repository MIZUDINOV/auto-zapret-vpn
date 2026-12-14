package dev.zvpn.uitest

import java.util.Locale

/**
 * События плеера YouTube из logcat (тег YT.mlplayer, уровень E):
 *
 *   1797268117.013  7049  7049 E YT.mlplayer: MedialibPlayerEvents[4].onPlaying(role=PRIMARY)
 *   1797268117.211  7049  7049 E YT.mlplayer: MedialibPlayerEvents[4].onProgressing(playbackStartSystemTimeMs=1797268117146)
 *   1797268245.044  7049  7049 E YT.mlplayer: MedialibPlayerEvents[50].onSeeking(positionMillis=0)
 *
 * Конец отсчёта — playbackStartSystemTimeMs (системное время, когда воспроизведение
 * реально пошло). Роль — из последнего onPlaying перед ним; засчитываем только
 * PRIMARY (сам ролик): иное — реклама или артефакт (например, «69 мс, role=d» сразу
 * после свайпа), такие старты пропускаем и ждём дальше.
 */
internal class YtLog(private val sh: Shell) {

    data class Line(val t: Long, val text: String)

    /**
     * Итог ожидания старта: ms == null — не дождались за таймаут; prepared — после t0
     * плеер начинал готовить новый ролик (onPreparing): нет — действие не сработало.
     */
    data class Start(val ms: Long?, val role: String, val skipped: List<String>, val prepared: Boolean) {
        /** Пропущенные старты «роль:мс» — для пояснения в CSV. */
        fun note(): String = if (skipped.isEmpty()) "" else "пропущено " + skipped.joinToString(" ")
    }

    data class Seek(val t: Long, val positionMs: Long)

    /** Строки журнала YouTube с временем ≥ fromMs (мс с эпохи). */
    fun since(fromMs: Long): List<Line> {
        val from = String.format(Locale.ROOT, "%d.%03d", fromMs / 1000, fromMs % 1000)
        return sh.run("logcat -d -v epoch -t $from -s YT.mlplayer:E 2>/dev/null")
            .lineSequence().mapNotNull(::parse).filter { it.t >= fromMs }.toList()
    }

    /**
     * Первое начало воспроизведения с ролью PRIMARY не раньше t0. Старты раньше t0
     * (прежний ролик) не считаются; роль — из onPlaying того же плеера
     * (MedialibPlayerEvents[N]) не раньше t0. fresh — засчитывать только новый ролик:
     * плеер, у которого после t0 был onPreparing (иначе это, например, повтор по кругу
     * текущего Shorts, когда свайп не сработал). Для перемотки fresh = false.
     */
    fun waitStart(t0: Long, timeoutMs: Long, fresh: Boolean = true, pollMs: Long = 100): Start {
        while (true) {
            val roles = HashMap<String, String>()
            val prepared = HashSet<String>()
            val sk = mutableListOf<String>()
            for (l in since(t0)) {
                val id = PLAYER.find(l.text)?.groupValues?.get(1) ?: "?"
                if (".onPreparing(" in l.text) prepared += id
                PLAYING.find(l.text)?.let { roles[id] = it.groupValues[1] }
                val v = START.find(l.text)?.groupValues?.get(1)?.toLongOrNull() ?: continue
                if (v < t0) continue
                val role = roles[id] ?: "-"
                when {
                    fresh && id !in prepared -> sk += "старый[$id]:${v - t0}"
                    role != "PRIMARY" -> sk += "$role:${v - t0}"
                    else -> return Start(v - t0, role, sk, true)
                }
            }
            if (System.currentTimeMillis() - t0 >= timeoutMs) {
                return Start(null, "-", sk, prepared.isNotEmpty())
            }
            Thread.sleep(pollMs)
        }
    }

    /** onSeeking (выбор позиции) не раньше t; null — перемотки не было за timeoutMs. */
    fun waitSeeking(t: Long, timeoutMs: Long = 3000): Seek? {
        while (true) {
            for (l in since(t)) {
                SEEKING.find(l.text)?.let { return Seek(l.t, it.groupValues[1].toLong()) }
            }
            if (System.currentTimeMillis() - t >= timeoutMs) return null
            Thread.sleep(100)
        }
    }

    companion object {
        private val PLAYER = Regex("""MedialibPlayerEvents\[(\d+)]""")
        private val PLAYING = Regex("""\.onPlaying\(role=([^),\s]+)""")
        private val START = Regex("""playbackStartSystemTimeMs=(\d+)""")
        private val SEEKING = Regex("""\.onSeeking\(positionMillis=(\d+)""")
        private val HEAD = Regex("""^\s*(\d+)\.(\d{1,3})\s""")

        fun parse(s: String): Line? {
            val m = HEAD.find(s) ?: return null
            val ms = m.groupValues[2].padEnd(3, '0').toLong()
            return Line(m.groupValues[1].toLong() * 1000 + ms, s)
        }
    }
}
