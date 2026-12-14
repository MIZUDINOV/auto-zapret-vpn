package dev.zvpn.uitest

import android.app.Instrumentation
import android.os.Bundle
import android.util.Log
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Итоги попыток: строка статуса инструментирования (ключ «zvpn» — CSV-строка,
 * «stream» — для человека) и дозапись в /sdcard/Download/zvpn-ui/<label>.csv
 * (пишет shell: у тестового APK нет прав на общую папку).
 *
 * Колонки: ts,label,arm,mode,i,ms,role,title,net,note,block,run,player
 *   i    — номер попытки в арме; «повтор» (тот же ролик) и «сбой» (сбой самого
 *          инструмента: не видно шкалы и т. п.) в статистику не входят
 *   ms   — от действия до начала воспроизведения; пусто — не стартовало за timeoutMs
 *   run  — время запуска серии (одна метка может дописываться несколькими запусками)
 *   player — события плеера/сети YouTube за попытку (PlayerLog): «имя[ код][×N];…»;
 *          колонка добавлена последней, у старых строк её нет (пусто)
 */
internal class Recorder(
    private val instr: Instrumentation,
    private val sh: Shell,
    private val p: Params,
) {
    val run: String = SimpleDateFormat("yyyyMMdd-HHmmss", Locale.ROOT).format(Date())
    val path = "$DIR/${p.label}.csv"
    private val ts = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS", Locale.ROOT)

    init {
        // Старый CSV (без player) дописываем дальше: заголовок — новый, старые строки короче.
        sh.run(
            "mkdir -p $DIR; [ -s ${Shell.q(path)} ] || echo $HEADER > ${Shell.q(path)}; " +
                "sed -i '1s/^$HEADER_V1$/$HEADER/' ${Shell.q(path)}",
        )
    }

    fun row(
        arm: String, mode: String, i: String, ms: Long?, role: String,
        title: String, net: String, note: String, block: Int, player: String = "",
    ) {
        val cols = listOf(
            ts.format(Date()), p.label, arm, mode, i, ms?.toString() ?: "", role,
            title, net, note, block.toString(), run, player,
        )
        val line = cols.joinToString(",") { csv(it) }
        // printf, а не echo: echo в mksh разбирает «\t», «\c» и т. п. в названиях роликов.
        sh.run("printf '%s\\n' ${Shell.q(line)} >> ${Shell.q(path)}")
        val human = ("$mode $arm #$i: ${ms?.let { "$it мс" } ?: "—"} $role «$title» $note".trim() +
            if (player.isNotEmpty()) " | плеер: $player" else "")
        status(line, human)
    }

    /** Служебная строка (начало, блоки, ошибки) — только в статус и logcat. */
    fun info(text: String) = status(null, text)

    private fun status(line: String?, human: String) {
        Log.i(TAG, human)
        val b = Bundle()
        if (line != null) b.putString("zvpn", line)
        b.putString("stream", "$human\n")
        instr.sendStatus(STATUS_CODE, b)
    }

    private fun csv(s: String): String {
        val t = s.replace('\n', ' ').replace('\r', ' ')
        return if (t.any { it == ',' || it == '"' }) "\"" + t.replace("\"", "\"\"") + "\"" else t
    }

    companion object {
        const val DIR = "/sdcard/Download/zvpn-ui"
        const val HEADER_V1 = "ts,label,arm,mode,i,ms,role,title,net,note,block,run"
        const val HEADER = "$HEADER_V1,player"
        const val TAG = "ZVPN-UI"
        /** Свой код статуса: не пересекается с кодами AndroidJUnitRunner (1, 0, −1…−4). */
        const val STATUS_CODE = 2
    }
}
