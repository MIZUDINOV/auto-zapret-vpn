package dev.zvpn.uitest

import java.util.Locale

/**
 * События плеера и сети YouTube за попытку — из logcat процесса YouTube
 * (logcat -d -v epoch, как YtLog), для колонки CSV «player».
 *
 * В CSV идут ТОЛЬКО имена событий, коды и счётчики: «ml.onPreparing×2;net_error -101;retry».
 * Ни адресов, ни параметров запросов, ни токенов: имя события собирается из
 * фиксированного словаря или из идентификатора [A-Za-z_]{1,32}, код — число или
 * ERR_ИМЯ; всё остальное в строке отбрасывается.
 */
internal class PlayerLog(private val sh: Shell) {

    /** Сводка событий в [fromMs, toMs] (мс с эпохи); "" — ничего интересного. */
    fun summary(fromMs: Long, toMs: Long): String {
        val pids = sh.run("pidof ${YouTube.PKG} 2>/dev/null").trim().split(Regex("""\s+""")).filter { it.isNotEmpty() }.toSet()
        if (pids.isEmpty()) return ""
        val from = String.format(Locale.ROOT, "%d.%03d", fromMs / 1000, fromMs % 1000)
        val counts = LinkedHashMap<String, Int>()
        for (line in sh.run("logcat -d -v epoch -t $from 2>/dev/null").lineSequence()) {
            val m = HEAD.find(line) ?: continue
            val t = m.groupValues[1].toLong() * 1000 + m.groupValues[2].padEnd(3, '0').toLong()
            if (t < fromMs || t > toMs || m.groupValues[3] !in pids) continue
            // HEAD: 4 — уровень, 5 — тег.
            val ev = classify(m.groupValues[5].trim(), m.groupValues[4], m.groupValues[6]) ?: continue
            counts[ev] = (counts[ev] ?: 0) + 1
        }
        // Не больше MAX_EVENTS имён: сначала события плеера и сетевые коды, затем по частоте
        // (а не первые по времени); сколько отброшено — «ещё×N».
        val ranked = counts.entries.sortedWith(compareBy<Map.Entry<String, Int>>({ rank(it.key) }, { -it.value }))
        val kept = ranked.take(MAX_EVENTS)
        val dropped = ranked.drop(MAX_EVENTS).sumOf { it.value }
        val parts = kept.map { if (it.value > 1) "${it.key}×${it.value}" else it.key }
        return (if (dropped > 0) parts + "ещё×$dropped" else parts).joinToString(";")
    }

    companion object {
        private const val MAX_EVENTS = 14

        //   1797268117.013  7049  7049 E YT.mlplayer: MedialibPlayerEvents[4].onPlaying(role=PRIMARY)
        private val HEAD = Regex("""^\s*(\d+)\.(\d{1,3})\s+(\d+)\s+\d+\s+([VDIWEF])\s+([^:]*?)\s*:\s(.*)$""")
        private val ML_EVENT = Regex("""MedialibPlayerEvents\[\d+]\.(on[A-Za-z]{1,30})\(""")
        private val NET_ERR = Regex("""net::(ERR_[A-Z_]{1,40})""")
        private val NET_CODE = Regex("""(?i)(?:net_?error|neterror|error_?code|errorCode|code)[=: ]+(-?\d{1,4})\b""")
        private val HTTP = Regex("""(?i)\b(?:http|status|response code)[ =:]+([1-5]\d\d)\b""")
        private val HTTP_BAD = Regex("""(?i)\b(?:http|status|response code)[ =:]+([45]\d\d)\b""")
        private val ID = Regex("""^[A-Za-z_][A-Za-z0-9_.]{0,31}$""")

        // События медиаплеера, которые есть у каждого старта: в сводку не идут.
        private val ML_ROUTINE = setOf(
            "onPlaying", "onProgressing", "onSeeking", "onSeeked", "onVideoSizeChanged", "onPlaybackRateChanged",
            "onVolumeChanged", "onPaused", "onBuffering", "onLoaded",
        )

        // Ключевые слова в строках прочих тегов процесса YouTube → имя события. С границей
        // слова слева, чтобы «install»/«information»/«quick» не давали stall/format/quic;
        // error — без неё («onError»).
        private val KEYWORDS = listOf(
            Regex("""\bonesie""") to "onesie",
            Regex("""\bsabr""") to "sabr",
            Regex("""\bfallback""") to "fallback",
            Regex("""\bretr(?:y|ies|ying)""") to "retry",
            Regex("""\btimed out|\btimeout""") to "timeout",
            Regex("""\bstall""") to "stall",
            Regex("""\brebuffer""") to "rebuffer",
            Regex("""\bformats?\b""") to "format",
            Regex("""\bquic\b""") to "quic",
            Regex("""exception""") to "exception",
            Regex("""error""") to "error",
            Regex("""\bfail""") to "fail",
        )
        private val ANY_LEVEL = setOf("onesie", "sabr", "fallback", "retry", "quic")

        /** Порядок в сводке: события плеера и сетевые коды раньше прочих. */
        private fun rank(ev: String): Int = when {
            ev.startsWith("ml.") -> 0
            ev.contains(" ERR_") || ev.contains(":http ") -> 1
            else -> 2
        }

        // Теги процесса YouTube, которые не про плеер/сеть (шум).
        private val NOISE = Regex("""^(HttpPingECatcherLogImpl|Bundle|nativeloader|Adreno.*|vulkan|SQLiteLog|GraphicsEnvironment|FA|MDX.*|CompatChangeReporter|Surface|HWUI|View|WindowOnBackDispatcher|Window.*|ApplicationLoaders|Zygote|libprocessgroup|aesa|AudioSystem|MediaRouter|LazyPlayerOverlay.*|YTPL\.audiomanager|BufferQueue.*|BLASTBufferQueue|ImeTracker|InputMethodManager.*|InsetsController|ViewRootImpl.*|Choreographer|OpenGLRenderer|Gralloc.*|qdgralloc|AdrenoUtils|chatty)$""")

        /** Имя события по тегу и тексту строки или null (не интересно). */
        fun classify(tag: String, level: String, msg: String): String? {
            if (NOISE.matches(tag)) return null
            val t = tag.takeIf { ID.matches(it) } ?: return null
            if (t == "YT.mlplayer") {
                val ev = ML_EVENT.find(msg)?.groupValues?.get(1)
                if (ev != null) return if (ev in ML_ROUTINE) null else "ml.$ev"
                return if (level == "E" && msg.contains("rror")) "ml.error" + code(msg) else null
            }
            val low = msg.lowercase(Locale.ROOT)
            val kw = KEYWORDS.firstOrNull { it.first.containsMatchIn(low) }?.second
            val warn = level == "W" || level == "E" || level == "F"
            // Только предупреждения и ошибки, или явные сетевые слова на любом уровне.
            if (kw != null && (warn || kw in ANY_LEVEL)) return "$t:$kw" + code(msg)
            // Сетевая ошибка Chromium — на любом уровне и без ключевого слова.
            NET_ERR.find(msg)?.let { return "$t:net " + it.groupValues[1] }
            if (warn) HTTP_BAD.find(msg)?.let { return "$t:http " + it.groupValues[1] }
            return if (level == "E" || level == "F") "$t:E" else null
        }

        /** Код ошибки: net::ERR_*, net_error/код или HTTP-статус; "" — нет. */
        private fun code(msg: String): String {
            NET_ERR.find(msg)?.let { return " " + it.groupValues[1] }
            NET_CODE.find(msg)?.let { return " " + it.groupValues[1] }
            HTTP.find(msg)?.let { return " " + it.groupValues[1] }
            return ""
        }
    }
}
