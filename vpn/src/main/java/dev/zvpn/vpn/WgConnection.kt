package dev.zvpn.vpn

import dev.zvpn.core.WgStatus

/** Состояние активного сервера WireGuard для UI (как в приложениях WireGuard/AmneziaWG). */
enum class WgConnKind {
    /** Сервер выбран, но не используется: VPN выключен или режим «Обход». */
    IDLE,
    /** VPN запускается или рукопожатия ещё не было (первые секунды). */
    CONNECTING,
    /** Свежее рукопожатие: сервер отвечает. */
    CONNECTED,
    /** Рукопожатия нет дольше [WgConnection.CONNECT_TIMEOUT_SEC] или оно устарело. */
    NO_RESPONSE,
    /** Устройство не поднялось (например, не найден адрес сервера). */
    ERROR,
}

/** Состояние и подпись к нему. */
data class WgConnection(val kind: WgConnKind, val text: String) {
    companion object {
        /**
         * Пороги по умолчанию (таймеры обычного WireGuard), если ядро не прислало
         * свои: для AmneziaWG 3 они считаются из RekeyAfterTime/RejectAfterTime/RekeyTimeout.
         * Ядро подталкивает рукопожатие сразу при подъёме; дольше — сервер не отвечает.
         */
        const val CONNECT_TIMEOUT_SEC = 15L

        /** Рукопожатие обновляется не реже раза в 2 минуты; старше 3 минут — ответа нет. */
        const val STALE_SEC = 180L

        /**
         * Состояние активного сервера по статусу VPN, режиму и ответу ядра.
         * [wg] — последний [WgStatus] (null — устройство не поднято и ошибок нет).
         */
        fun of(status: VpnStatus, mode: VpnMode, wg: WgStatus?, online: Boolean = true): WgConnection = when {
            status is VpnStatus.Starting -> WgConnection(WgConnKind.CONNECTING, "Подключается…")
            status !is VpnStatus.Running -> WgConnection(WgConnKind.IDLE, "Ожидает: VPN выключен")
            !mode.needsServer -> WgConnection(WgConnKind.IDLE, "Ожидает: в режиме «Обход» не используется")
            // Сети нет: соединения через сервер не рвём — продолжатся, когда она появится.
            !online -> WgConnection(WgConnKind.CONNECTING, "Нет сети — ждём, соединения продолжатся")
            wg == null -> WgConnection(WgConnKind.CONNECTING, "Подключается…")
            wg.error.isNotEmpty() -> WgConnection(WgConnKind.ERROR, "Ошибка: ${wg.error}")
            wg.handshakeAgeSec < 0 && wg.upSec < wg.connectTimeoutSec.ifZero(CONNECT_TIMEOUT_SEC) ->
                WgConnection(WgConnKind.CONNECTING, "Подключается…")
            wg.handshakeAgeSec < 0 ->
                WgConnection(WgConnKind.NO_RESPONSE, "Сервер не отвечает (${formatAge(wg.upSec)} без ответа)")
            // Рукопожатие было, но данные через сервер не проходят (сеть не
            // пропускает трафик к серверу — белые списки, роутер без интернета).
            !wg.responding ->
                WgConnection(WgConnKind.NO_RESPONSE, "Сервер не отвечает — данные через туннель не проходят")
            wg.handshakeAgeSec > wg.staleAfterSec.ifZero(STALE_SEC) ->
                WgConnection(WgConnKind.NO_RESPONSE, "Сервер не отвечает (последний ответ ${formatAge(wg.handshakeAgeSec)} назад)")
            else -> WgConnection(WgConnKind.CONNECTED, "Подключён · рукопожатие ${formatAge(wg.handshakeAgeSec)} назад")
        }

        private fun Long.ifZero(def: Long) = if (this > 0) this else def

        fun formatAge(sec: Long): String = when {
            sec < 60 -> "$sec с"
            sec < 3600 -> "${sec / 60} мин"
            else -> "${sec / 3600} ч"
        }
    }
}
