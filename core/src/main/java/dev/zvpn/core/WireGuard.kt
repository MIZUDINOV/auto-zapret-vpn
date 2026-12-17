package dev.zvpn.core

import org.json.JSONArray
import org.json.JSONObject

/** Замечание к конфигу WireGuard. [line] == 0 — к конфигу целиком. */
data class WgIssue(val line: Int, val isError: Boolean, val message: String)

/** Сводка конфига для показа перед сохранением. Ключей в ней нет. */
data class WgSummary(
    val endpoint: String,
    val addresses: List<String>,
    val dns: List<String>,
    val peers: Int,
    val mtu: Int,
    /** AllowedIPs покрывают весь IPv4: через сервер откроется любой сайт. */
    val fullTunnel: Boolean,
    /** «WireGuard» или «AmneziaWG …» (версия — по параметрам маскировки). */
    val protocol: String = "WireGuard",
) {
    /** Конфиг с маскировкой AmneziaWG. */
    val isAmnezia: Boolean get() = protocol.startsWith("AmneziaWG")
}

/** Итог проверки конфига ядром (core/go/internal/wg: Check). */
data class WgParseResult(val ok: Boolean, val issues: List<WgIssue>, val summary: WgSummary?) {
    val errors: List<WgIssue> get() = issues.filter { it.isError }
    val warnings: List<WgIssue> get() = issues.filterNot { it.isError }

    companion object {
        /** Ответ ядра (JSON wg.Result). */
        fun parse(json: String): WgParseResult {
            val o = JSONObject(json)
            val issues = o.optJSONArray("issues")?.objects()?.map {
                WgIssue(it.optInt("line"), it.optString("severity") == "error", it.optString("msg"))
            }.orEmpty()
            val summary = o.optJSONObject("summary")?.let { s ->
                WgSummary(
                    endpoint = s.optString("endpoint"),
                    addresses = s.optJSONArray("addresses").strings(),
                    dns = s.optJSONArray("dns").strings(),
                    peers = s.optInt("peers"),
                    mtu = s.optInt("mtu"),
                    fullTunnel = s.optBoolean("fullTunnel"),
                    protocol = s.optString("protocol").ifEmpty { "WireGuard" },
                )
            }
            return WgParseResult(o.optBoolean("ok") && summary != null, issues, summary)
        }

        private fun JSONArray.objects(): List<JSONObject> = (0 until length()).map { getJSONObject(it) }
        private fun JSONArray?.strings(): List<String> = this?.let { a -> (0 until a.length()).map { a.getString(it) } }.orEmpty()
    }
}

/**
 * Состояние устройства WireGuard в ядре (zvWGStatus).
 * [handshakeAgeSec] < 0 — рукопожатия ещё не было; [error] — почему не поднялся.
 */
data class WgStatus(
    val up: Boolean,
    val server: String,
    val endpoint: String,
    val handshakeAgeSec: Long,
    /** Сколько секунд устройство поднято (для «подключается» в первые секунды). */
    val upSec: Long,
    val rxBytes: Long,
    val txBytes: Long,
    val error: String,
    /** Рукопожатие старше — «не отвечает» (по таймерам конфига; 0 — ядро не прислало). */
    val staleAfterSec: Long = 0,
    /** Без рукопожатия дольше после подъёма — «не отвечает» (0 — ядро не прислало). */
    val connectTimeoutSec: Long = 0,
    /** Путь через сервер передаёт данные (проба ядра; старое ядро — всегда true). */
    val responding: Boolean = true,
) {
    companion object {
        fun parse(json: String): WgStatus? {
            if (json.isEmpty()) return null
            val o = JSONObject(json)
            return WgStatus(
                up = o.optBoolean("up"),
                server = o.optString("server"),
                endpoint = o.optString("endpoint"),
                handshakeAgeSec = o.optLong("handshakeAgeSec", -1),
                upSec = o.optLong("upSec"),
                rxBytes = o.optLong("rx"),
                txBytes = o.optLong("tx"),
                error = o.optString("error"),
                staleAfterSec = o.optLong("staleAfterSec"),
                connectTimeoutSec = o.optLong("connectTimeoutSec"),
                responding = o.optBoolean("responding", true),
            )
        }
    }
}

/** Больше этого конфиг WireGuard не бывает (как MaxConfigSize в ядре). */
const val WG_MAX_CONFIG_BYTES = 64 * 1024
