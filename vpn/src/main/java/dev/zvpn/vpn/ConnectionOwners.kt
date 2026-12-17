package dev.zvpn.vpn

import android.content.Context
import android.net.ConnectivityManager
import android.os.Process
import android.util.LruCache
import java.net.InetAddress
import java.net.InetSocketAddress

/**
 * Какое приложение открыло соединение: система сообщает UID владельца сокета
 * (только активному VPN-приложению, Android 10+), а UID переводится в имя пакета.
 *
 * Вызывается из потоков ядра на каждое новое соединение; межпроцессный вызов
 * занимает до ~1 мс, ядро делает его параллельно с подключением к серверу.
 */
internal class ConnectionOwners(context: Context, private val cm: ConnectivityManager) {
    private val pm = context.packageManager

    // UID → имя пакета ("" — не определить). UID приложения не меняется, пока оно установлено.
    private val names = LruCache<Int, String>(256)

    fun ownerApp(proto: Int, srcIp: String, srcPort: Int, dstIp: String, dstPort: Int): String? {
        val uid = try {
            // Адреса числовые: getByName не делает DNS-запросов.
            val src = InetSocketAddress(InetAddress.getByName(srcIp), srcPort)
            val dst = InetAddress.getByName(dstIp)
            var u = cm.getConnectionOwnerUid(proto, src, InetSocketAddress(dst, dstPort))
            if (u == Process.INVALID_UID && proto == UDP) {
                // Неподключённый UDP-сокет (QUIC без connect()): у сокета нет
                // удалённого адреса — ищем по локальному с пустым удалённым.
                val any = InetAddress.getByName(if (dst is java.net.Inet6Address) "::" else "0.0.0.0")
                u = cm.getConnectionOwnerUid(proto, src, InetSocketAddress(any, 0))
            }
            u
        } catch (_: SecurityException) {
            return null // мы уже не активный VPN
        } catch (_: IllegalArgumentException) {
            return null
        }
        if (uid == Process.INVALID_UID) return null
        names.get(uid)?.let { return it.ifEmpty { null } }
        // Общий UID (несколько пакетов): все через запятую — ядро сверяет
        // с приложениями сервисов каждый; системные UID дают имя вида
        // «android.uid.system:1000».
        val pkg = pm.getPackagesForUid(uid)?.takeIf { it.isNotEmpty() }?.sorted()?.joinToString(",")
            ?: pm.getNameForUid(uid).orEmpty()
        names.put(uid, pkg)
        return pkg.ifEmpty { null }
    }

    private companion object {
        const val UDP = 17 // IPPROTO_UDP
    }
}
