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
            cm.getConnectionOwnerUid(
                proto,
                InetSocketAddress(InetAddress.getByName(srcIp), srcPort),
                InetSocketAddress(InetAddress.getByName(dstIp), dstPort),
            )
        } catch (_: SecurityException) {
            return null // мы уже не активный VPN
        } catch (_: IllegalArgumentException) {
            return null
        }
        if (uid == Process.INVALID_UID) return null
        names.get(uid)?.let { return it.ifEmpty { null } }
        // Для общего UID (несколько пакетов) берём первый; системные UID дают
        // имя вида «android.uid.system:1000».
        val pkg = pm.getPackagesForUid(uid)?.firstOrNull() ?: pm.getNameForUid(uid).orEmpty()
        names.put(uid, pkg)
        return pkg.ifEmpty { null }
    }
}
