package dev.zvpn.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat

/**
 * Скелет VPN-сервиса.
 *
 * Сейчас он только проверяет цепочку «согласие → foreground → establish()»:
 * поднимает TUN с маршрутом лишь на служебную подсеть 10.111.222.0/24,
 * поэтому интернет телефона не затрагивается. Чтение пакетов из TUN
 * и передача fd в нативное ядро появятся на этапе 1 (WireGuard).
 */
class ZVpnService : VpnService() {

    private var tun: ParcelFileDescriptor? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        return when (intent?.action) {
            ACTION_STOP -> {
                shutdown()
                START_NOT_STICKY
            }
            // ACTION_START или запуск системой (always-on VPN, intent == null)
            else -> {
                startup()
                START_STICKY
            }
        }
    }

    private fun startup() {
        ServiceCompat.startForeground(
            this,
            NOTIFICATION_ID,
            buildNotification(),
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
        )
        if (tun != null) return
        try {
            tun = Builder()
                .setSession("zvpn")
                .setMtu(1500)
                .addAddress("10.111.222.1", 32)
                .addRoute("10.111.222.0", 24)
                .setBlocking(false)
                .establish()
                ?: throw IllegalStateException("establish() вернул null: нет согласия на VPN")
            Log.i(TAG, "TUN поднят, core=${dev.zvpn.core.NativeCore.version}")
            VpnController.update(VpnStatus.Running(System.currentTimeMillis()))
        } catch (e: Exception) {
            Log.e(TAG, "Не удалось поднять TUN", e)
            VpnController.update(VpnStatus.Error(e.message ?: e.javaClass.simpleName))
            shutdown(keepStatus = true)
        }
    }

    private fun shutdown(keepStatus: Boolean = false) {
        tun?.close()
        tun = null
        if (!keepStatus) VpnController.update(VpnStatus.Stopped)
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onRevoke() {
        // Пользователь отключил VPN в системе или включил другой VPN.
        Log.i(TAG, "VPN отозван системой")
        shutdown()
    }

    override fun onDestroy() {
        tun?.close()
        tun = null
        super.onDestroy()
    }

    private fun buildNotification(): Notification {
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL_ID, "VPN", NotificationManager.IMPORTANCE_LOW),
        )
        val launch = packageManager.getLaunchIntentForPackage(packageName)?.let {
            android.app.PendingIntent.getActivity(
                this, 0, it, android.app.PendingIntent.FLAG_IMMUTABLE,
            )
        }
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("ZVPN работает")
            .setContentText("Режим: ${VpnController.mode.value}")
            .setOngoing(true)
            .setContentIntent(launch)
            .build()
    }

    companion object {
        const val ACTION_START = "dev.zvpn.vpn.START"
        const val ACTION_STOP = "dev.zvpn.vpn.STOP"
        private const val TAG = "ZVpnService"
        private const val CHANNEL_ID = "vpn_status"
        private const val NOTIFICATION_ID = 1
    }
}
