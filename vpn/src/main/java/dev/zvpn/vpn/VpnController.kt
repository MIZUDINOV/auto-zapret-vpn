package dev.zvpn.vpn

import android.content.Context
import android.content.Intent
import android.net.VpnService
import androidx.core.content.ContextCompat
import dev.zvpn.core.CoreStats
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/** Режимы работы из ТЗ. */
enum class VpnMode { WIREGUARD, DIRECT, AUTO }

sealed interface VpnStatus {
    data object Stopped : VpnStatus
    data object Starting : VpnStatus
    data class Running(val since: Long) : VpnStatus
    data class Error(val message: String) : VpnStatus
}

/**
 * Связь UI с VPN-сервисом внутри одного процесса.
 * UI читает [status], а управляет через [start] и [stop].
 */
object VpnController {
    private val _status = MutableStateFlow<VpnStatus>(VpnStatus.Stopped)
    val status: StateFlow<VpnStatus> = _status.asStateFlow()

    private val _stats = MutableStateFlow<CoreStats?>(null)

    /** Счётчики ядра раз в секунду, пока VPN работает; null — ядро не запущено. */
    val stats: StateFlow<CoreStats?> = _stats.asStateFlow()

    private val _mode = MutableStateFlow(VpnMode.AUTO)
    val mode: StateFlow<VpnMode> = _mode.asStateFlow()

    fun setMode(mode: VpnMode) {
        _mode.value = mode
    }

    /** Intent системного диалога согласия на VPN или null, если согласие уже есть. */
    fun prepare(context: Context): Intent? = VpnService.prepare(context)

    fun start(context: Context) {
        _status.value = VpnStatus.Starting
        val intent = Intent(context, ZVpnService::class.java).setAction(ZVpnService.ACTION_START)
        ContextCompat.startForegroundService(context, intent)
    }

    fun stop(context: Context) {
        val intent = Intent(context, ZVpnService::class.java).setAction(ZVpnService.ACTION_STOP)
        context.startService(intent)
    }

    /** Ошибка, возникшая до запуска сервиса (например, отказ в согласии на VPN). */
    fun reportError(message: String) {
        _status.value = VpnStatus.Error(message)
    }

    internal fun update(status: VpnStatus) {
        _status.value = status
    }

    internal fun updateStats(stats: CoreStats?) {
        _stats.value = stats
    }
}
