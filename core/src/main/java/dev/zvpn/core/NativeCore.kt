package dev.zvpn.core

import android.content.Context
import android.util.Log
import java.io.File
import java.util.TimeZone
import org.json.JSONObject

/**
 * Вызовы ядра в Kotlin-часть. Методы вызываются из потоков ядра по имени через JNI.
 */
interface CoreCallbacks {
    /** VpnService.protect(fd): сокет ядра идёт мимо нашего же VPN. */
    fun protect(fd: Int): Boolean

    /**
     * Имя пакета приложения, открывшего соединение (по UID от системы), или null.
     * [proto] — 6 (TCP) или 17 (UDP); src — адрес приложения внутри VPN, dst — сервер.
     */
    fun ownerApp(proto: Int, srcIp: String, srcPort: Int, dstIp: String, dstPort: Int): String?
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
    /** AUTO: соединений, переведённых на сервер внутри себя (незаметно для приложения). */
    val autoFallbackConns: Long = 0,
    /** AUTO: сколько раз группа сервиса уходила на сервер для новых соединений / возвращалась. */
    val autoFallbackOn: Long = 0,
    val autoFallbackOff: Long = 0,
    /** Соединений через сервер, переживших смену сети без разрыва. */
    val keptOnNetChange: Long = 0,
    /** AUTO: групп сервисов через сервер сейчас. */
    val autoFallbackNow: Long = 0,
    /** AUTO: узлов через сервер сейчас (с первой неудачи на узле). */
    val autoNodesNow: Long = 0,
    /** AUTO: переходов внутри соединения с замером и сумма их времени от SYN, мс. */
    val autoSwitchN: Long = 0,
    val autoSwitchMsSum: Long = 0,
    /** AUTO: эпизодов «неудача → первые данные через сервер», сумма и худшее время, мс. */
    val autoRecoverN: Long = 0,
    val autoRecoverMsSum: Long = 0,
    val autoRecoverMsMax: Long = 0,
    /**
     * Режим «Обход»: группы сервисов, у которых обход в этой сети сейчас не
     * работает («YouTube·video»), — показываются ошибкой на экране.
     */
    val bypassDown: List<String> = emptyList(),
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
                autoFallbackConns = l("autoFallbackConns"),
                autoFallbackOn = l("autoFallbackOn"), autoFallbackOff = l("autoFallbackOff"),
                keptOnNetChange = l("keptOnNetChange"), autoFallbackNow = l("autoFallbackNow"),
                autoNodesNow = l("autoNodesNow"), autoSwitchN = l("autoSwitchN"), autoSwitchMsSum = l("autoSwitchMsSum"),
                autoRecoverN = l("autoRecoverN"), autoRecoverMsSum = l("autoRecoverMsSum"), autoRecoverMsMax = l("autoRecoverMsMax"),
                bypassDown = o.optJSONArray("bypassDown")?.let { a -> List(a.length()) { a.optString(it) } }.orEmpty(),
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
    fun start(tunFd: Int, mtu: Int, dns: List<String>, netKey: String, callbacks: CoreCallbacks): String? =
        nativeStart(tunFd, mtu, dns.joinToString(","), netKey, callbacks)

    /**
     * Физическая сеть сменилась: новые DNS-серверы; при [reset] ядро обрывает все
     * соединения, чтобы приложения сразу переподключились через новую сеть.
     */
    fun networkChanged(dns: List<String>, reset: Boolean, netKey: String) =
        nativeNetworkChanged(dns.joinToString(","), reset, netKey)

    /** Забыть все подобранные стратегии обхода (подбор заново); заодно забывается и здоровье узлов. */
    fun forgetStrategies() = nativeForgetStrategies()

    /** Забыть здоровье узлов во всех сетях: карантины, хронические уровни, nodehealth.json. */
    fun forgetNodes() = nativeForgetNodes()

    /**
     * Здоровье узлов текущей сети для отладки: первая строка — сводка
     * (подозрение/карантин/хронические), дальше — по строке на узел.
     */
    fun health(): String = nativeHealth()

    /**
     * Правки настроек (JSON policy.Overrides) поверх умолчаний ядра. Применяются сразу,
     * в том числе к работающему VPN. Возвращает null или текст ошибки (настройки прежние).
     */
    fun configure(overridesJson: String, wireGuardAvailable: Boolean = false): String? =
        nativeConfigure(overridesJson, wireGuardAvailable)

    /**
     * Проверка конфига WireGuard перед импортом: замечания по строкам и сводка без ключей.
     * Байты, а не строка: ядро само поймёт, что файл не текстовый. Работает без запущенного VPN.
     */
    fun parseWireGuard(conf: ByteArray): WgParseResult = WgParseResult.parse(nativeWgParse(conf))

    /**
     * Активный конфиг WireGuard (null — сервера нет) и его имя для журнала.
     * Если ядро работает и режиму нужен сервер, устройство поднимается или
     * заменяется сразу (может блокировать на время DNS-запроса адреса сервера).
     * Возвращает null или текст ошибки.
     */
    fun setWireGuard(conf: ByteArray?, name: String): String? =
        nativeWgSet(conf ?: ByteArray(0), name.toByteArray(Charsets.UTF_8))

    /** Состояние WireGuard или null, если устройство не поднято и ошибок нет. */
    fun wireGuardStatus(): WgStatus? = WgStatus.parse(nativeWgStatus())

    /** Останавливает ядро: обрывает соединения и закрывает TUN-fd. Блокирует до ~3 с. */
    fun stop() = nativeStop()

    fun stats(): CoreStats = CoreStats.parse(nativeStats())

    /** Счётчики ядра как есть (JSON) — для отладки и замеров. */
    fun statsJson(): String = nativeStats()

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
    @JvmStatic private external fun nativeStart(fd: Int, mtu: Int, dns: String, netKey: String, callbacks: CoreCallbacks): String?
    @JvmStatic private external fun nativeNetworkChanged(dns: String, reset: Boolean, netKey: String)
    @JvmStatic private external fun nativeForgetStrategies()
    @JvmStatic private external fun nativeForgetNodes()
    @JvmStatic private external fun nativeConfigure(overrides: String, wg: Boolean): String?
    @JvmStatic private external fun nativeStop()
    @JvmStatic private external fun nativeStats(): String
    @JvmStatic private external fun nativeJournal(since: Long, max: Int): String
    @JvmStatic private external fun nativeJournalFiles(): String
    @JvmStatic private external fun nativeHealth(): String
    @JvmStatic private external fun nativeWgParse(conf: ByteArray): String
    @JvmStatic private external fun nativeWgSet(conf: ByteArray, name: ByteArray): String?
    @JvmStatic private external fun nativeWgStatus(): String
}

/** Короткие функции записи в общий журнал из Kotlin-кода. */
object Journal {
    fun d(msg: String) = NativeCore.log(LogLevel.DEBUG, msg)
    fun i(msg: String) = NativeCore.log(LogLevel.INFO, msg)
    fun w(msg: String) = NativeCore.log(LogLevel.WARN, msg)
    fun e(msg: String) = NativeCore.log(LogLevel.ERROR, msg)
}
