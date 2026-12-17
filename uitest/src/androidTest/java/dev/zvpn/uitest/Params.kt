package dev.zvpn.uitest

import android.os.Bundle
import android.util.Base64

/**
 * Параметры серии из аргументов инструментирования (am instrument -e ключ значение).
 * Любой строковый ключ можно передать в base64 (UTF-8) под именем «ключ_b64» —
 * так run_ui.py передаёт JSON правок, запросы и метки без возни с кавычками adb shell.
 *
 *   mode        video | shorts | seek | related
 *   n           попыток на арм (без армов — всего), по умолчанию 10
 *   query       поисковый запрос (video; для related — откуда начать); несколько
 *               через «|» — по запросу на блок по кругу
 *   id          ролик для seek (по умолчанию O6dG7anDD-k, 36 мин)
 *   label       метка серии (имя CSV, метки журнала)
 *   armA, armB  JSON правок ядра для армов (заменяют все правки); если задан хоть
 *               один — серия A/B, недостающий арм = «{}»
 *   block       попыток в блоке (5); pattern — порядок блоков (ABBA, по кругу,
 *               пока у каждого арма не наберётся n)
 *   forgetNodes забыть здоровье узлов перед каждым блоком (false)
 *   finalOverrides правки после серии с армами (по умолчанию «{}» — сброс)
 *   timeoutMs   предел ожидания старта (15000); holdMs — сколько дать ролику играть
 *   cardOffset, listTop, thumbRow, barY — геометрия экрана (под 1080×2340)
 */
internal class Params(private val b: Bundle) {

    fun str(key: String): String? {
        b.getString("${key}_b64")?.let {
            return String(Base64.decode(it, Base64.DEFAULT), Charsets.UTF_8)
        }
        return b.getString(key)
    }

    fun int(key: String, def: Int) = str(key)?.trim()?.toIntOrNull() ?: def
    private fun long(key: String, def: Long) = str(key)?.trim()?.toLongOrNull() ?: def
    private fun bool(key: String) = str(key)?.trim()?.lowercase() in setOf("1", "true", "yes", "да")

    val mode = (str("mode") ?: "video").trim()
    val n = int("n", 10)
    // Без -e query — случайные ролики: общий запрос из большого набора, свой порядок на каждую серию.
    val queries = (str("query")?.split('|')?.map { it.trim() }?.filter { it.isNotEmpty() }
        ?.takeIf { it.isNotEmpty() } ?: RANDOM_QUERIES.shuffled())

    companion object {
        val RANDOM_QUERIES = listOf(
            "музыка", "новости", "путешествия", "рецепты", "футбол", "котики", "наука", "история",
            "автомобили", "природа", "космос", "обзор", "влог", "юмор", "спорт", "игры", "пианино",
            "документальный", "дом", "животные", "город", "горы", "море", "техника", "рыбалка",
            "travel", "cooking", "music live", "documentary", "street food", "drone", "science",
        )
    }
    val videoId = str("id")?.trim()?.takeIf { it.isNotEmpty() } ?: "O6dG7anDD-k"
    val label = (str("label") ?: mode).trim().replace(Regex("""[^\p{L}\p{N}._-]+"""), "_")
    val armA = str("armA")
    val armB = str("armB")
    val withArms = armA != null || armB != null
    val block = int("block", 5).coerceAtLeast(1)
    val pattern = (str("pattern") ?: "ABBA").uppercase().filter { it == 'A' || it == 'B' }.ifEmpty { "ABBA" }
    val forgetNodes = bool("forgetNodes")
    val finalOverrides = str("finalOverrides") ?: "{}"
    val timeoutMs = long("timeoutMs", 15000)
    val holdMs = long(
        "holdMs",
        when (mode) { "shorts" -> 5000; "seek" -> 7000; else -> 6000 },
    )
    val cardOffset = int("cardOffset", 330)
    // Верх зоны карточек: ниже строки поиска; на странице ролика (related) — ниже плеера.
    val listTop = int("listTop", if (mode == "related") 1000 else 300)
    val thumbRow = int("thumbRow", 670)
    val barY = int("barY", 685)
    // blindY — запасной режим, если карточки выдачи не видны в дереве доступности
    // (YouTube 21.50 с конца 2026-12-17 их не отдаёт): нажимать карточку по y и
    // листать список на cardOffset+blindY-150 (высота карточки). 0 — выключено.
    val blindY = int("blindY", 0)

    // cycle — номер цикла шаблона (ABBA): один запрос на весь цикл, чтобы армы листали один и тот же список.
    data class Block(val k: Int, val arm: String, val count: Int, val overrides: String?, val cycle: Int)

    /** Блоки серии: с армами — по шаблону ABBA… до n на арм; без — блоки по block до n. */
    fun schedule(): List<Block> {
        val out = mutableListOf<Block>()
        if (!withArms) {
            var done = 0
            while (done < n) {
                val c = minOf(block, n - done)
                out += Block(out.size + 1, "-", c, null, out.size)
                done += c
            }
            return out
        }
        val done = mutableMapOf('A' to 0, 'B' to 0)
        val arms = pattern.toSet() // арм, которого нет в шаблоне, не запускается
        var p = 0
        while (arms.any { done.getValue(it) < n }) {
            val arm = pattern[p % pattern.length]
            val cyc = p / pattern.length
            p++
            val left = n - done.getValue(arm)
            if (left <= 0) continue
            val c = minOf(block, left)
            out += Block(out.size + 1, arm.toString(), c, if (arm == 'A') armA ?: "{}" else armB ?: "{}", cyc)
            done[arm] = done.getValue(arm) + c
        }
        return out
    }

    override fun toString() =
        "mode=$mode n=$n label=$label query=${queries.joinToString("|")} id=$videoId " +
            "arms=${if (withArms) "A/B $pattern block=$block" else "нет"} forgetNodes=$forgetNodes " +
            "timeoutMs=$timeoutMs holdMs=$holdMs"
}
