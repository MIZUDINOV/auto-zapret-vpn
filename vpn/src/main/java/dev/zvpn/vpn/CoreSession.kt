package dev.zvpn.vpn

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import dev.zvpn.core.CoreStats
import dev.zvpn.core.Journal
import dev.zvpn.core.NativeCore
import dev.zvpn.core.CoreCallbacks
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch

/**
 * Запуск и остановка ядра — в одной очереди на весь процесс.
 *
 * Очередь общая, а не у экземпляра сервиса: при быстром «выкл → вкл» старый
 * экземпляр ещё останавливает ядро (до ~3 с), а команда «вкл» уже пришла.
 * Общая очередь гарантирует порядок stop → start и не даёт двум запускам
 * пересечься.
 */
internal object CoreSession {
    @OptIn(ExperimentalCoroutinesApi::class)
    private val queue = CoroutineScope(SupervisorJob() + Dispatchers.IO.limitedParallelism(1))

    // Состояние ниже меняется только из очереди.
    private var owner: ZVpnService? = null
    private var monitor: UnderlyingNetworkMonitor? = null
    private var network: Network? = null
    private var statsJob: Job? = null

    /**
     * MTU интерфейса VPN. Соединения приложений завершаются в стеке ядра, поэтому
     * MTU не связан с реальной сетью: большой MTU = меньше пакетов и системных
     * вызовов на тот же объём (замеры — docs/stage1-results.md).
     */
    private const val MTU = 9000
    private const val TUN_V4 = "10.111.222.1"
    private const val TUN_V6 = "fd00:7a76::1"

    /** Виртуальный DNS внутри TUN; его обслуживает ядро (core/go/bridge: dnsAddr). */
    private const val TUN_DNS = "10.111.222.2"
    private val FALLBACK_DNS = listOf("1.1.1.1", "8.8.8.8")

    fun start(service: ZVpnService, startId: Int) {
        queue.launch { doStart(service, startId) }
    }

    /** Останавливает ядро и гасит сервис, если после [startId] не пришло новых команд. */
    fun stop(service: ZVpnService, startId: Int, reason: String, status: VpnStatus = VpnStatus.Stopped) {
        queue.launch {
            doStop(reason)
            finish(service, startId, status)
        }
    }

    /**
     * Сменились режим или сервер WireGuard: передать ядру. В той же очереди, что
     * запуск и остановка, — чтобы не пересечься с ними и не держать главный поток
     * (подъём WireGuard ждёт DNS-ответа об адресе сервера).
     */
    fun reconfigure() {
        queue.launch {
            VpnController.applyToCore()?.let { Journal.w("настройки WireGuard/режима не применены: $it") }
        }
    }

    /** Сервис уничтожается системой: ядро, если оно его, тоже останавливаем. */
    fun serviceDestroyed(service: ZVpnService) {
        queue.launch { if (owner === service) doStop("сервис уничтожен системой") }
    }

    private fun doStart(service: ZVpnService, startId: Int) {
        if (owner != null) {
            if (owner === service) return // уже работает
            doStop("перезапуск сервиса")
        }
        VpnController.update(VpnStatus.Starting)
        val cm = service.getSystemService(ConnectivityManager::class.java)
        val underlying = cm.activeNetwork?.takeIf { isPhysical(cm, it) }
        val server = VpnController.wireGuard.value.active
        Journal.i("── сессия: ${deviceInfo(service)}; режим ${VpnController.mode.value}; " +
            "сервер WireGuard ${server?.let { "«${it.name}» (${it.endpoint})" } ?: "не выбран"}; " +
            "сеть ${underlying?.let { describe(service, cm, it) } ?: "не определена"}")
        // Режим и конфиг — до запуска: ядро поднимет WireGuard сразу при старте.
        VpnController.applyToCore()?.let { Journal.w("настройки WireGuard/режима не применены: $it") }

        val dns = dnsServers(cm, underlying)
        val netKey = NetworkKeys.of(service, cm, underlying)
        Journal.i("сеть для обхода: ${netKey.key} (${netKey.details})")
        val pfd = try {
            buildTun(service, underlying)
        } catch (e: Exception) {
            Journal.e("VPN не поднялся: ${e.message ?: e.javaClass.simpleName}")
            finish(service, startId, VpnStatus.Error("Не удалось поднять VPN: ${e.message ?: e.javaClass.simpleName}"))
            return
        }
        // Дальше fd принадлежит ядру: оно закроет его при остановке.
        val fd = pfd.detachFd()
        val owners = ConnectionOwners(service, cm)
        val callbacks = object : CoreCallbacks {
            override fun protect(fd: Int) = service.protect(fd)
            override fun ownerApp(proto: Int, srcIp: String, srcPort: Int, dstIp: String, dstPort: Int) =
                owners.ownerApp(proto, srcIp, srcPort, dstIp, dstPort)
        }
        val error = NativeCore.start(fd, MTU, dns, netKey.key, callbacks)
        if (error != null) {
            ParcelFileDescriptor.adoptFd(fd).close()
            Journal.e("ядро не запустилось: $error")
            finish(service, startId, VpnStatus.Error("Ядро не запустилось: $error"))
            return
        }
        owner = service
        network = underlying
        VpnController.updateOnline(underlying != null)

        monitor = UnderlyingNetworkMonitor(service, cm) { net, desc ->
            queue.launch { onNetwork(service, cm, net, desc) }
        }.also { it.start() }
        statsJob = startStatsPolling()

        VpnController.update(VpnStatus.Running(System.currentTimeMillis()))
        Journal.i("VPN работает: режим ${VpnController.mode.value}, DNS сети $dns")
    }

    private fun onNetwork(service: ZVpnService, cm: ConnectivityManager, net: Network?, desc: String) {
        if (owner !== service) return
        // Система должна знать, через какую сеть реально идёт трафик VPN:
        // от этого зависят «лимитность» и значок сети.
        service.setUnderlyingNetworks(net?.let { arrayOf(it) })
        val changed = net != network
        network = net
        VpnController.updateOnline(net != null)
        if (net == null) {
            NativeCore.networkChanged(emptyList(), reset = true, netKey = "none")
            Journal.i("сеть потеряна → прямые соединения оборваны, через сервер — ждут сеть; новые не пройдут, пока она не появится")
            return
        }
        val dns = dnsServers(cm, net)
        val netKey = NetworkKeys.of(service, cm, net)
        // Соединения рвём только при смене самой сети, а не её свойств (например, «проверена»).
        NativeCore.networkChanged(dns, reset = changed, netKey = netKey.key)
        if (changed) Journal.i("сеть для обхода: ${netKey.key} (${netKey.details})")
        Journal.i(if (changed) "сеть сменилась: $desc → новые соединения через неё, DNS $dns" else "сеть: $desc")
    }

    private fun doStop(reason: String) {
        statsJob?.cancel()
        statsJob = null
        monitor?.stop()
        monitor = null
        if (owner != null) {
            Journal.i("остановка VPN: $reason")
            NativeCore.stop()
            owner = null
            network = null
        }
        VpnController.updateTraffic(null)
        VpnController.updateOnline(true)
    }

    private fun finish(service: ZVpnService, startId: Int, status: VpnStatus) {
        // stopSelfResult(startId) гасит сервис, только если после startId не пришло
        // новых команд. Иначе их обработает очередь, и статус выставят они.
        if (service.stopSelfResult(startId)) VpnController.update(status)
    }

    private fun buildTun(service: ZVpnService, underlying: Network?): ParcelFileDescriptor {
        val builder = service.newBuilder()
            .setSession("ZVPN")
            .setMtu(MTU)
            .addAddress(TUN_V4, 30)
            .addAddress(TUN_V6, 126)
            .addDnsServer(TUN_DNS)
            .setBlocking(false)
            // Лимитность VPN берётся из нижележащей сети.
            .setMetered(false)
        RouteSet.ipv4Routes().forEach { builder.addRoute(it.address, it.len) }
        builder.addRoute(RouteSet.IPV6_ROUTE, RouteSet.IPV6_ROUTE_LEN)
        underlying?.let { builder.setUnderlyingNetworks(arrayOf(it)) }
        return builder.establish() ?: throw IllegalStateException("нет согласия на VPN")
    }

    /** Опрос счётчиков раз в секунду, но только пока кто-то (экран) на них подписан. */
    private fun startStatsPolling(): Job = CoroutineScope(Dispatchers.Default).launch {
        VpnController.trafficSubscribers.map { it > 0 }.distinctUntilChanged().collectLatest { visible ->
            if (!visible) return@collectLatest
            var prev: CoreStats? = null
            var prevAt = 0L
            while (true) {
                val s = NativeCore.stats()
                val now = SystemClock.elapsedRealtimeNanos()
                var down = 0L
                var up = 0L
                prev?.let { p ->
                    val dt = (now - prevAt).coerceAtLeast(1) / 1e9
                    down = ((s.bytesDown - p.bytesDown) / dt).toLong().coerceAtLeast(0)
                    up = ((s.bytesUp - p.bytesUp) / dt).toLong().coerceAtLeast(0)
                }
                val wg = NativeCore.wireGuardStatus()
                VpnController.updateTraffic(Traffic(s, downPerSec = down, upPerSec = up, atNanos = now, wg = wg))
                prev = s
                prevAt = now
                delay(1000)
            }
        }
    }

    private fun isPhysical(cm: ConnectivityManager, network: Network): Boolean =
        cm.getNetworkCapabilities(network)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == false

    private fun describe(context: Context, cm: ConnectivityManager, network: Network): String =
        cm.getNetworkCapabilities(network)?.let { UnderlyingNetworkMonitor.describe(context, network, it) } ?: "#$network"

    private fun dnsServers(cm: ConnectivityManager, network: Network?): List<String> {
        val lp = network?.let { cm.getLinkProperties(it) }
        val list = lp?.dnsServers.orEmpty().mapNotNull { it.hostAddress }
        if (lp?.isPrivateDnsActive == true) {
            Journal.i("в системе включён «Частный DNS» (${lp.privateDnsServerName ?: "автоматически"})")
        }
        return list.ifEmpty { FALLBACK_DNS }
    }

    private fun deviceInfo(context: Context): String {
        val app = runCatching { context.packageManager.getPackageInfo(context.packageName, 0).versionName }.getOrNull()
        return "${Build.MANUFACTURER} ${Build.MODEL}, Android ${Build.VERSION.RELEASE} (SDK ${Build.VERSION.SDK_INT}), " +
            "приложение $app, ядро ${NativeCore.version.substringBefore(' ')}"
    }
}
