package dev.zvpn.core

import android.content.Context
import android.util.Log
import java.io.File
import java.util.TimeZone
import org.json.JSONObject

/** Вызывает VpnService.protect(fd), чтобы сокет ядра шёл мимо нашего же VPN. */
fun interface SocketProtector {
    fun protect(fd: Int): Boolean
}

/** Счётчики ядра (см. core/go/internal/stats). */
data class CoreStats(
    val bytesUp: Long = 0,
    val bytesDown: Long = 0,
    val directUp: Long = 0,
    val directDown: Long = 0,
    val serverUp: Long = 0,
    val serverDown: Long = 0,
    val tcpActive: Long = 0,
    val tcpTotal: Long = 0,
    val udpActive: Long = 0,
    val udpTotal: Long = 0,
    val dialTimeout: Long = 0,
    val dialRefused: Long = 0,
    val dialUnreachable: Long = 0,
    val dialProtect: Long = 0,
    val dialOther: Long = 0,
    val appAbandoned: Long = 0,
    val dnsQueries: Long = 0,
    val dnsFailures: Long = 0,
    val networkResets: Long = 0,
    val resetConns: Long = 0,
    val halfCloseIdles: Long = 0,
) {
    val dialErrors: Long get() = dialTimeout + dialRefused + dialUnreachable + dialProtect + dialOther

    companion object {
        fun parse(json: String): CoreStats {
            val o = JSONObject(json)
            fun l(k: String) = o.optLong(k)
            return CoreStats(
                bytesUp = l("bytesUp"), bytesDown = l("bytesDown"),
                directUp = l("directUp"), directDown = l("directDown"),
                serverUp = l("serverUp"), serverDown = l("serverDown"),
                tcpActive = l("tcpActive"), tcpTotal = l("tcpTotal"),
                udpActive = l("udpActive"), udpTotal = l("udpTotal"),
                dialTimeout = l("dialTimeout"), dialRefused = l("dialRefused"),
                dialUnreachable = l("dialUnreachable"), dialProtect = l("dialProtect"),
                dialOther = l("dialOther"), appAbandoned = l("appAbandoned"),
                dnsQueries = l("dnsQueries"), dnsFailures = l("dnsFailures"),
                networkResets = l("networkResets"), resetConns = l("resetConns"),
                halfCloseIdles = l("halfCloseIdles"),
            )
        }
    }
}

enum class LogLevel { DEBUG, INFO, WARN, ERROR }

/** Запись общего журнала ядра и приложения. */
data class JournalEntry(val seq: Long, val timeMillis: Long, val level: LogLevel, val src: String, val msg: String)

/**
 * Точка входа в нативное ядро: libzvpncore.so (JNI, C) → libzvgo.so (Go).
 * Журнал ядра и приложения — один: файлы в filesDir/journal и logcat с тегами zv-core / zv-app.
 */
object NativeCore {
    init {
        System.loadLibrary("zvpncore")
    }

    @Volatile private var initialized = false

    val version: String get() = nativeVersion()

    /** Однократная инициализация: журнал и колбэки. Безопасно вызывать много раз. */
    @Synchronized
    fun init(context: Context) {
        if (initialized) return
        val dir = File(context.filesDir, "journal")
        val tzOffsetSec = TimeZone.getDefault().getOffset(System.currentTimeMillis()) / 1000
        nativeInit(dir.absolutePath, tzOffsetSec)?.let { Log.e("zv-app", "журнал не открылся: $it") }
        initialized = true
    }

    /** Какие сокет-опции для приёмов обхода доступны на этом устройстве. */
    fun probeKernel(): String = nativeProbeKernel()

    fun setLogLevel(level: LogLevel) = nativeSetLogLevel(level.ordinal)

    /** Запись Kotlin-части приложения в общий журнал. */
    fun log(level: LogLevel, msg: String) {
        if (initialized) nativeLog(level.ordinal, msg) else Log.println(Log.INFO, "zv-app", msg)
    }

    /**
     * Запускает ядро на TUN-fd (после detachFd() ядро владеет fd и закроет его само).
     * [dns] — DNS-серверы текущей сети. Возвращает null при успехе или текст ошибки.
     */
    fun start(tunFd: Int, mtu: Int, dns: List<String>, protector: SocketProtector): String? =
        nativeStart(tunFd, mtu, dns.joinToString(","), protector)

    /**
     * Физическая сеть сменилась: новые DNS-серверы; при [reset] ядро обрывает все
     * соединения, чтобы приложения сразу переподключились через новую сеть.
     */
    fun networkChanged(dns: List<String>, reset: Boolean) = nativeNetworkChanged(dns.joinToString(","), reset)

    /** Останавливает ядро: обрывает соединения и закрывает TUN-fd. Блокирует до ~3 с. */
    fun stop() = nativeStop()

    fun stats(): CoreStats = CoreStats.parse(nativeStats())

    /** Записи журнала с номером больше [since] (не больше [max] последних). */
    fun journal(since: Long, max: Int = 500): List<JournalEntry> =
        nativeJournal(since, max).lineSequence().filter { it.isNotEmpty() }.mapNotNull { line ->
            val p = line.split('\t', limit = 5)
            if (p.size < 5) return@mapNotNull null
            JournalEntry(
                seq = p[0].toLong(),
                timeMillis = p[1].toLong(),
                level = LogLevel.entries.getOrElse(p[2].toInt()) { LogLevel.INFO },
                src = p[3],
                msg = p[4],
            )
        }.toList()

    /** Файлы журнала от старого к новому (буфер предварительно сбрасывается на диск). */
    fun journalFiles(): List<File> =
        nativeJournalFiles().lines().filter { it.isNotEmpty() }.map(::File)

    @JvmStatic private external fun nativeVersion(): String
    @JvmStatic private external fun nativeProbeKernel(): String
    @JvmStatic private external fun nativeInit(dir: String, tzOffsetSec: Int): String?
    @JvmStatic private external fun nativeSetLogLevel(level: Int)
    @JvmStatic private external fun nativeLog(level: Int, msg: String)
    @JvmStatic private external fun nativeStart(fd: Int, mtu: Int, dns: String, protector: SocketProtector): String?
    @JvmStatic private external fun nativeNetworkChanged(dns: String, reset: Boolean)
    @JvmStatic private external fun nativeStop()
    @JvmStatic private external fun nativeStats(): String
    @JvmStatic private external fun nativeJournal(since: Long, max: Int): String
    @JvmStatic private external fun nativeJournalFiles(): String
}

/** Короткие функции записи в общий журнал из Kotlin-кода. */
object Journal {
    fun d(msg: String) = NativeCore.log(LogLevel.DEBUG, msg)
    fun i(msg: String) = NativeCore.log(LogLevel.INFO, msg)
    fun w(msg: String) = NativeCore.log(LogLevel.WARN, msg)
    fun e(msg: String) = NativeCore.log(LogLevel.ERROR, msg)
}
