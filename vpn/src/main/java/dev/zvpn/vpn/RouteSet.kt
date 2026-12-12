package dev.zvpn.vpn

/** IPv4-префикс; адрес хранится как беззнаковое 32-битное число в Long. */
internal data class Prefix4(val addr: Long, val len: Int) {
    init {
        require(len in 0..32) { "bad prefix length $len" }
    }

    /** Содержит ли этот префикс префикс [o] целиком. */
    fun contains(o: Prefix4): Boolean =
        len <= o.len && (addr ushr (32 - len)) == (o.addr ushr (32 - len))

    fun overlaps(o: Prefix4): Boolean = contains(o) || o.contains(this)

    val address: String
        get() = "${addr ushr 24 and 0xff}.${addr ushr 16 and 0xff}.${addr ushr 8 and 0xff}.${addr and 0xff}"

    override fun toString() = "$address/$len"

    companion object {
        fun parse(cidr: String): Prefix4 {
            val (ip, len) = cidr.split('/')
            val addr = ip.split('.').fold(0L) { acc, part -> (acc shl 8) or part.toLong() }
            return Prefix4(addr, len.toInt())
        }
    }
}

/**
 * Маршруты VPN: весь IPv4-интернет, кроме локальных и служебных сетей.
 *
 * Локальная сеть (роутер, adb по Wi-Fi, принтеры) идёт мимо VPN. Вместо
 * Builder.excludeRoute (только API 33+) считаем дополнение — работает с API 29.
 */
internal object RouteSet {
    val excludedV4: List<Prefix4> = listOf(
        "0.0.0.0/8",       // «эта сеть»
        "10.0.0.0/8",      // частные сети
        "127.0.0.0/8",     // loopback
        "169.254.0.0/16",  // link-local
        "172.16.0.0/12",   // частные сети
        "192.168.0.0/16",  // частные сети
        "224.0.0.0/4",     // multicast
        "240.0.0.0/4",     // зарезервировано и broadcast
    ).map(Prefix4::parse)

    /** Глобальный IPv6 unicast: ULA (fc00::/7) и link-local (fe80::/10) остаются вне VPN. */
    const val IPV6_ROUTE = "2000::"
    const val IPV6_ROUTE_LEN = 3

    fun ipv4Routes(excluded: List<Prefix4> = excludedV4): List<Prefix4> {
        val out = mutableListOf<Prefix4>()
        fun walk(p: Prefix4) {
            when {
                excluded.any { it.contains(p) } -> Unit
                excluded.none { it.overlaps(p) } -> out += p
                else -> {
                    val half = 1L shl (31 - p.len)
                    walk(Prefix4(p.addr, p.len + 1))
                    walk(Prefix4(p.addr + half, p.len + 1))
                }
            }
        }
        walk(Prefix4(0, 0))
        return out
    }
}
