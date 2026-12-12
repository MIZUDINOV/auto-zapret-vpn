package dev.zvpn.core

/**
 * Точка входа в нативное ядро (libzvpncore.so).
 *
 * Сейчас это заглушка: версия и проба возможностей ядра Linux.
 * Позже здесь появятся запуск/остановка ядра с fd TUN-интерфейса,
 * передача настроек (режим, WireGuard, профили сервисов) и чтение статистики.
 */
object NativeCore {
    init {
        System.loadLibrary("zvpncore")
    }

    val version: String get() = nativeVersion()

    /** Какие сокет-опции для приёмов обхода доступны на этом устройстве. */
    fun probeKernel(): String = nativeProbeKernel()

    @JvmStatic private external fun nativeVersion(): String
    @JvmStatic private external fun nativeProbeKernel(): String
}
