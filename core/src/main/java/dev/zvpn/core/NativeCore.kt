package dev.zvpn.core

import org.json.JSONObject

/** Вызывает VpnService.protect(fd), чтобы сокет ядра шёл мимо нашего же VPN. */
fun interface SocketProtector {
    fun protect(fd: Int): Boolean
}

/** Счётчики ядра (см. core/go/internal/stats). */
data class CoreStats(
    val bytesUp: Long = 0,
    val bytesDown: Long = 0,
    val tcpActive: Long = 0,
    val tcpTotal: Long = 0,
    val udpActive: Long = 0,
    val udpTotal: Long = 0,
    val dialTimeout: Long = 0,
    val dialRefused: Long = 0,
    val dialUnreachable: Long = 0,
    val dialProtect: Long = 0,
    val dialOther: Long = 0,
) {
    val dialErrors: Long get() = dialTimeout + dialRefused + dialUnreachable + dialProtect + dialOther

    companion object {
        fun parse(json: String): CoreStats {
            val o = JSONObject(json)
            return CoreStats(
                bytesUp = o.optLong("bytesUp"),
                bytesDown = o.optLong("bytesDown"),
                tcpActive = o.optLong("tcpActive"),
                tcpTotal = o.optLong("tcpTotal"),
                udpActive = o.optLong("udpActive"),
                udpTotal = o.optLong("udpTotal"),
                dialTimeout = o.optLong("dialTimeout"),
                dialRefused = o.optLong("dialRefused"),
                dialUnreachable = o.optLong("dialUnreachable"),
                dialProtect = o.optLong("dialProtect"),
                dialOther = o.optLong("dialOther"),
            )
        }
    }
}

enum class CoreLogLevel { DEBUG, INFO, WARN, ERROR }

/**
 * Точка входа в нативное ядро: libzvpncore.so (JNI, C) → libzvgo.so (Go).
 * Журнал ядра пишется в logcat с тегом «zvcore».
 */
object NativeCore {
    init {
        System.loadLibrary("zvpncore")
    }

    val version: String get() = nativeVersion()

    /** Какие сокет-опции для приёмов обхода доступны на этом устройстве. */
    fun probeKernel(): String = nativeProbeKernel()

    /**
     * Запускает ядро на TUN-fd (после detachFd() ядро владеет fd и закроет его само).
     * Возвращает null при успехе или текст ошибки.
     */
    fun start(tunFd: Int, mtu: Int, protector: SocketProtector, logLevel: CoreLogLevel = CoreLogLevel.INFO): String? =
        nativeStart(tunFd, mtu, logLevel.ordinal, protector)

    /** Останавливает ядро: обрывает соединения и закрывает TUN-fd. Блокирует до ~3 с. */
    fun stop() = nativeStop()

    fun stats(): CoreStats = CoreStats.parse(nativeStats())

    @JvmStatic private external fun nativeVersion(): String
    @JvmStatic private external fun nativeProbeKernel(): String
    @JvmStatic private external fun nativeStart(fd: Int, mtu: Int, logLevel: Int, protector: SocketProtector): String?
    @JvmStatic private external fun nativeStop()
    @JvmStatic private external fun nativeStats(): String
}
