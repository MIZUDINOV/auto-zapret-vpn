package dev.zvpn.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import dev.zvpn.core.NativeCore
import dev.zvpn.core.SocketProtector
import java.net.InetAddress
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

/**
 * VPN-сервис этапа 1: весь интернет-трафик телефона идёт в TUN, Go-ядро собирает
 * его в соединения и отправляет каждое напрямую через текущую сеть (без обхода).
 *
 * Запуск и остановка ядра идут последовательно в отдельном потоке:
 * остановка может занять до ~3 с, на главном потоке это грозило бы ANR.
 */
class ZVpnService : VpnService() {

    @OptIn(ExperimentalCoroutinesApi::class)
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO.limitedParallelism(1))

    private var running = false
    private var monitor: UnderlyingNetworkMonitor? = null
    private var statsJob: Job? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        return when (intent?.action) {
            ACTION_STOP -> {
                scope.launch { stopCore(); finish(VpnStatus.Stopped) }
                START_NOT_STICKY
            }
            // ACTION_START или перезапуск системой (always-on VPN, intent == null)
            else -> {
                ServiceCompat.startForeground(
                    this, NOTIFICATION_ID, buildNotification(), ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
                )
                scope.launch { startCore() }
                START_STICKY
            }
        }
    }

    private fun startCore() {
        if (running) return
        VpnController.update(VpnStatus.Starting)
        val cm = getSystemService(ConnectivityManager::class.java)
        val underlying = cm.activeNetwork?.takeIf { isPhysical(cm, it) }
        Log.i(TAG, "старт: сеть ${underlying?.let { describe(cm, it) } ?: "не определена"}, режим ${VpnController.mode.value}")

        val pfd = try {
            buildTun(cm, underlying)
        } catch (e: Exception) {
            Log.e(TAG, "не удалось поднять TUN", e)
            fail("Не удалось поднять VPN: ${e.message ?: e.javaClass.simpleName}")
            return
        }
        // Дальше fd принадлежит ядру: оно закроет его при остановке.
        val fd = pfd.detachFd()
        val error = NativeCore.start(fd, MTU, SocketProtector { protect(it) })
        if (error != null) {
            Log.e(TAG, "ядро не запустилось: $error")
            ParcelFileDescriptor.adoptFd(fd).close()
            fail("Ядро не запустилось: $error")
            return
        }
        running = true

        monitor = UnderlyingNetworkMonitor(cm) { network, desc ->
            // Система должна знать, через какую сеть реально идёт трафик VPN:
            // от этого зависят «лимитность» и значок сети.
            setUnderlyingNetworks(network?.let { arrayOf(it) })
            if (network == null) {
                Log.i(TAG, "сеть потеряна → новые соединения не пройдут, пока сеть не появится")
            } else {
                Log.i(TAG, "сеть изменилась: $desc → новые соединения пойдут через неё")
            }
        }.also { it.start() }

        statsJob = scope.launch {
            while (isActive) {
                VpnController.updateStats(NativeCore.stats())
                delay(1000)
            }
        }
        VpnController.update(VpnStatus.Running(System.currentTimeMillis()))
        Log.i(TAG, "VPN работает, core=${NativeCore.version}")
    }

    private fun buildTun(cm: ConnectivityManager, underlying: Network?): ParcelFileDescriptor {
        val builder = Builder()
            .setSession("ZVPN")
            .setMtu(MTU)
            .addAddress(TUN_V4, 30)
            .addAddress(TUN_V6, 126)
            .setBlocking(false)
            // Лимитность VPN берётся из нижележащей сети.
            .setMetered(false)
        RouteSet.ipv4Routes().forEach { builder.addRoute(it.address, it.len) }
        builder.addRoute(RouteSet.IPV6_ROUTE, RouteSet.IPV6_ROUTE_LEN)

        val dns = underlying?.let { cm.getLinkProperties(it)?.dnsServers }.orEmpty()
            .ifEmpty { FALLBACK_DNS.map(InetAddress::getByName) }
        dns.forEach(builder::addDnsServer)
        Log.i(TAG, "DNS: ${dns.joinToString { it.hostAddress ?: "?" }}")

        underlying?.let { builder.setUnderlyingNetworks(arrayOf(it)) }
        return builder.establish() ?: throw IllegalStateException("нет согласия на VPN")
    }

    private fun stopCore() {
        statsJob?.cancel()
        statsJob = null
        monitor?.stop()
        monitor = null
        if (running) {
            NativeCore.stop()
            running = false
            Log.i(TAG, "ядро остановлено")
        }
        VpnController.updateStats(null)
    }

    private fun fail(message: String) {
        stopCore()
        finish(VpnStatus.Error(message))
    }

    private fun finish(status: VpnStatus) {
        VpnController.update(status)
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onRevoke() {
        // Пользователь отключил VPN в системе или включил другой VPN.
        Log.i(TAG, "VPN отозван системой")
        scope.launch { stopCore(); finish(VpnStatus.Stopped) }
    }

    override fun onDestroy() {
        scope.launch {
            stopCore()
            scope.cancel()
        }
        super.onDestroy()
    }

    private fun isPhysical(cm: ConnectivityManager, network: Network): Boolean =
        cm.getNetworkCapabilities(network)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == false

    private fun describe(cm: ConnectivityManager, network: Network): String =
        cm.getNetworkCapabilities(network)?.let(UnderlyingNetworkMonitor::describe) ?: "?"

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
            .setContentText("Напрямую, без обхода (этап 1)")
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

        private const val MTU = 1500
        private const val TUN_V4 = "10.111.222.1"
        private const val TUN_V6 = "fd00:7a76::1"
        private val FALLBACK_DNS = listOf("1.1.1.1", "8.8.8.8")
    }
}
