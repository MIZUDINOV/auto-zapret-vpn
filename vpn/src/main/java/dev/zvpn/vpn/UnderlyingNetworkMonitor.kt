package dev.zvpn.vpn

import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import android.os.Handler
import android.os.Looper

/**
 * Следит за физической сетью, через которую реально идёт трафик (Wi-Fi или мобильная).
 *
 * Наш процесс сам находится внутри VPN, поэтому обычный default-network callback
 * вернул бы наш же VPN. Запрос с NOT_VPN даёт лучшую физическую сеть.
 */
internal class UnderlyingNetworkMonitor(
    private val cm: ConnectivityManager,
    private val onChange: (network: Network?, description: String) -> Unit,
) {
    private var current: Network? = null
    private var currentDesc = ""

    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
            val desc = describe(caps)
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
        fun describe(caps: NetworkCapabilities): String {
            val type = when {
                caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "Wi-Fi"
                caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "мобильная"
                caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "Ethernet"
                else -> "другая"
            }
            val metered = if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)) "" else ", лимитная"
            return type + metered
        }
    }
}
