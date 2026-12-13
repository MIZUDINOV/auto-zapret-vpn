package dev.zvpn.vpn

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.telephony.SubscriptionManager
import android.telephony.TelephonyManager
import java.net.Inet4Address
import java.security.MessageDigest

/**
 * Ключ сети для кэша стратегий обхода: стратегия, подобранная для одной сети,
 * не годится для другой (у разных провайдеров разный DPI).
 *
 *  - Wi-Fi: хэш шлюза, подсети IPv4 и DNS-серверов. Имя сети (SSID) без
 *    разрешения на геолокацию недоступно. Ограничение: два роутера с одинаковыми
 *    заводскими настройками (192.168.0.1/24) дадут один ключ.
 *  - Мобильная: код оператора (MCC+MNC) SIM-карты данных и роуминг.
 *  - Прочее: тип сети и хэш тех же параметров.
 */
internal object NetworkKeys {
    data class NetKey(val key: String, val details: String)

    fun of(context: Context, cm: ConnectivityManager, network: Network?): NetKey {
        if (network == null) return NetKey("none", "нет сети")
        val caps = cm.getNetworkCapabilities(network)
        val lp = cm.getLinkProperties(network)
        val gw = lp?.routes?.firstOrNull { it.isDefaultRoute && it.gateway is Inet4Address }?.gateway?.hostAddress
            ?: lp?.routes?.firstOrNull { it.isDefaultRoute && it.gateway != null }?.gateway?.hostAddress
        val v4 = lp?.linkAddresses?.firstOrNull { it.address is Inet4Address }
        val subnet = v4?.let { "${networkAddress(it.address.address, it.prefixLength)}/${it.prefixLength}" }
        val dns = lp?.dnsServers?.mapNotNull { it.hostAddress }?.sorted()?.joinToString(",").orEmpty()
        val roaming = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_ROAMING) == false

        return when {
            caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true -> {
                val parts = "gw=$gw;net=$subnet;dns=$dns"
                NetKey("wifi:" + hash(parts), "Wi-Fi, шлюз $gw, подсеть $subnet, DNS $dns")
            }
            caps?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true -> {
                val (mccmnc, name) = operator(context)
                val key = "cell:$mccmnc" + if (roaming) ":roam" else ""
                NetKey(key, "мобильная $name ($mccmnc)" + if (roaming) ", роуминг" else "")
            }
            else -> {
                val type = if (caps?.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) == true) "eth" else "other"
                NetKey("$type:" + hash("gw=$gw;net=$subnet;dns=$dns"), "$type, шлюз $gw, подсеть $subnet")
            }
        }
    }

    private fun operator(context: Context): Pair<String, String> {
        val tm = context.getSystemService(TelephonyManager::class.java) ?: return "?" to "?"
        val sub = SubscriptionManager.getDefaultDataSubscriptionId()
        val data = if (sub != SubscriptionManager.INVALID_SUBSCRIPTION_ID) tm.createForSubscriptionId(sub) else tm
        val code = data.networkOperator.ifBlank { data.simOperator }.ifBlank { "?" }
        val name = data.networkOperatorName.ifBlank { data.simOperatorName }.ifBlank { "?" }
        return code to name
    }

    private fun networkAddress(addr: ByteArray, prefix: Int): String {
        val out = addr.copyOf()
        for (i in out.indices) {
            val bits = (prefix - i * 8).coerceIn(0, 8)
            val mask = if (bits == 0) 0 else (0xff shl (8 - bits)) and 0xff
            out[i] = (out[i].toInt() and mask).toByte()
        }
        return out.joinToString(".") { (it.toInt() and 0xff).toString() }
    }

    private fun hash(s: String): String {
        val d = MessageDigest.getInstance("SHA-256").digest(s.toByteArray())
        return d.take(5).joinToString("") { "%02x".format(it) }
    }
}
