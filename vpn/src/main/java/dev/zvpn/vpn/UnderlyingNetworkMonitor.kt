package dev.zvpn.vpn

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.telephony.SubscriptionManager
import android.telephony.TelephonyManager

/**
 * Следит за физической сетью, через которую реально идёт трафик (Wi-Fi или мобильная).
 *
 * Наш процесс сам находится внутри VPN, поэтому обычный default-network callback
 * вернул бы наш же VPN. Запрос с NOT_VPN даёт лучшую физическую сеть.
 * [onChange] вызывается при смене сети или её описания (тип, оператор, роуминг).
 */
internal class UnderlyingNetworkMonitor(
    private val context: Context,
    private val cm: ConnectivityManager,
    private val onChange: (network: Network?, description: String) -> Unit,
) {
    private var current: Network? = null
    private var currentDesc = ""

    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
            val desc = describe(context, network, caps)
            if (network != current || desc != currentDesc) {
                current = network
                currentDesc = desc
                onChange(network, desc)
            }
        }

        override fun onLost(network: Network) {
            if (network == current) {
                current = null
                currentDesc = ""
                onChange(null, "нет сети")
            }
        }
    }

    fun start() {
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val handler = Handler(Looper.getMainLooper())
        if (Build.VERSION.SDK_INT >= 31) {
            // Не удерживает сеть поднятой, просто сообщает лучшую подходящую.
            cm.registerBestMatchingNetworkCallback(request, callback, handler)
        } else {
            cm.requestNetwork(request, callback, handler)
        }
    }

    fun stop() {
        try {
            cm.unregisterNetworkCallback(callback)
        } catch (_: IllegalArgumentException) {
            // колбэк уже снят
        }
    }

    companion object {
        /** «Wi-Fi #119» или «мобильная MTS RUS, роуминг #121» для журнала. */
        fun describe(context: Context, network: Network, caps: NetworkCapabilities): String {
            val parts = mutableListOf<String>()
            parts += when {
                caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "Wi-Fi"
                caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "мобильная " + operatorName(context)
                caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "Ethernet"
                else -> "другая"
            }
            if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_ROAMING)) parts += "роуминг"
            if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)) parts += "лимитная"
            if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) parts += "без проверки интернета"
            return parts.joinToString(", ") + " #$network"
        }

        /** Оператор SIM-карты, через которую идут мобильные данные. Разрешений не требует. */
        private fun operatorName(context: Context): String {
            val tm = context.getSystemService(TelephonyManager::class.java) ?: return "?"
            val sub = SubscriptionManager.getDefaultDataSubscriptionId()
            val data = if (sub != SubscriptionManager.INVALID_SUBSCRIPTION_ID) tm.createForSubscriptionId(sub) else tm
            return data.networkOperatorName.ifBlank { data.simOperatorName }.ifBlank { "?" }
        }
    }
}
