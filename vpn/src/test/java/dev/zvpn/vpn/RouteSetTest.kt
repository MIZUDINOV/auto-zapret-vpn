package dev.zvpn.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RouteSetTest {
    private val routes = RouteSet.ipv4Routes()

    private fun routed(ip: String) = routes.any { it.contains(Prefix4.parse("$ip/32")) }

    @Test
    fun publicAddressesAreRouted() {
        listOf("1.1.1.1", "8.8.8.8", "142.250.74.14", "100.64.0.1", "9.255.255.255", "11.0.0.0", "223.255.255.255")
            .forEach { assertTrue("$it must go through VPN", routed(it)) }
    }

    @Test
    fun localAddressesAreExcluded() {
        listOf("192.168.88.1", "10.111.222.1", "172.16.0.1", "172.31.255.255", "169.254.1.1", "127.0.0.1", "224.0.0.251", "255.255.255.255", "0.0.0.0")
            .forEach { assertFalse("$it must bypass VPN", routed(it)) }
    }

    @Test
    fun routesDoNotOverlapAndCoverEverythingElse() {
        for (i in routes.indices) for (j in i + 1 until routes.size) {
            assertFalse("${routes[i]} overlaps ${routes[j]}", routes[i].overlaps(routes[j]))
        }
        val total = routes.sumOf { 1L shl (32 - it.len) } + RouteSet.excludedV4.sumOf { 1L shl (32 - it.len) }
        assertEquals(1L shl 32, total)
    }

    @Test
    fun parseAndFormat() {
        assertEquals("172.16.0.0/12", Prefix4.parse("172.16.0.0/12").toString())
    }
}
