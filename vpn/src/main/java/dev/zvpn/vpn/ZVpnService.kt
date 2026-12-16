package dev.zvpn.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import dev.zvpn.core.Journal
import java.util.concurrent.atomic.AtomicInteger

/**
 * VPN-сервис: держит foreground-уведомление и передаёт команды в [CoreSession],
 * где ядро запускается и останавливается в общей для процесса очереди.
 */
class ZVpnService : VpnService() {

    /** Номер последней команды: им гасим сервис при отзыве VPN системой. */
    private val lastStartId = AtomicInteger()

    override fun onCreate() {
        super.onCreate()
        VpnController.init(this)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        lastStartId.set(startId)
        return when (intent?.action) {
            ACTION_STOP -> {
                CoreSession.stop(this, startId, "выключено пользователем")
                START_NOT_STICKY
            }
            // ACTION_START или перезапуск системой (always-on VPN, intent == null)
            else -> {
                if (intent == null) Journal.i("VPN перезапущен системой")
                ServiceCompat.startForeground(
                    this, NOTIFICATION_ID, buildNotification(), ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
                )
                CoreSession.start(this, startId)
                START_STICKY
            }
        }
    }

    internal fun newBuilder(): Builder = Builder()

    override fun onRevoke() {
        // Пользователь отключил VPN в системе или включил другой VPN.
        CoreSession.stop(this, lastStartId.get(), "VPN отозван системой (выключен в настройках или включён другой VPN)")
    }

    override fun onDestroy() {
        CoreSession.serviceDestroyed(this)
        super.onDestroy()
    }

    private fun buildNotification(): Notification {
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL_ID, "VPN", NotificationManager.IMPORTANCE_LOW),
        )
        val launch = packageManager.getLaunchIntentForPackage(packageName)?.let {
            PendingIntent.getActivity(this, 0, it, PendingIntent.FLAG_IMMUTABLE)
        }
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("ZVPN работает")
            .setContentText(notificationText())
            .setOngoing(true)
            .setContentIntent(launch)
            .build()
    }

    private fun notificationText(): String {
        val server = VpnController.wireGuard.value.active?.name
        return when (VpnController.mode.value) {
            VpnMode.DIRECT -> "Обход: напрямую через провайдера"
            VpnMode.WIREGUARD -> "Через сервер WireGuard${server?.let { " «$it»" }.orEmpty()}"
            VpnMode.AUTO -> "Авто: обход, остальное через ${server?.let { "«$it»" } ?: "сервер"}"
        }
    }

    companion object {
        const val ACTION_START = "dev.zvpn.vpn.START"
        const val ACTION_STOP = "dev.zvpn.vpn.STOP"
        private const val CHANNEL_ID = "vpn_status"
        private const val NOTIFICATION_ID = 1
    }
}
