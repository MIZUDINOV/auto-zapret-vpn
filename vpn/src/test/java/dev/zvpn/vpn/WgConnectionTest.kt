package dev.zvpn.vpn

import dev.zvpn.core.WgStatus
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class WgConnectionTest {
    private val running = VpnStatus.Running(0)

    private fun wg(handshake: Long = -1, up: Long = 0, error: String = "") =
        WgStatus(up = error.isEmpty(), server = "s", endpoint = "1.2.3.4:51820", handshakeAgeSec = handshake,
            upSec = up, rxBytes = 0, txBytes = 0, error = error)

    private fun kind(status: VpnStatus, mode: VpnMode, w: WgStatus?) = WgConnection.of(status, mode, w).kind

    @Test
    fun idleWhenVpnOffOrDirectMode() {
        assertEquals(WgConnKind.IDLE, kind(VpnStatus.Stopped, VpnMode.WIREGUARD, null))
        assertEquals(WgConnKind.IDLE, kind(VpnStatus.Error("x"), VpnMode.AUTO, null))
        // В «Обходе» сервер не трогается — даже если статус ядра остался от прошлого режима.
        assertEquals(WgConnKind.IDLE, kind(running, VpnMode.DIRECT, wg(handshake = 5)))
    }

    @Test
    fun connectingWhileStartingOrFirstSeconds() {
        assertEquals(WgConnKind.CONNECTING, kind(VpnStatus.Starting, VpnMode.WIREGUARD, null))
        assertEquals(WgConnKind.CONNECTING, kind(running, VpnMode.WIREGUARD, null))
        assertEquals(WgConnKind.CONNECTING, kind(running, VpnMode.AUTO, wg(up = 3)))
    }

    @Test
    fun connectedWithFreshHandshake() {
        val c = WgConnection.of(running, VpnMode.WIREGUARD, wg(handshake = 7, up = 60))
        assertEquals(WgConnKind.CONNECTED, c.kind)
        assertEquals("Подключён · рукопожатие 7 с назад", c.text)
        assertEquals(WgConnKind.CONNECTED, kind(running, VpnMode.AUTO, wg(handshake = WgConnection.STALE_SEC)))
    }

    @Test
    fun noResponseWithoutHandshakeOrStale() {
        assertEquals(WgConnKind.NO_RESPONSE, kind(running, VpnMode.WIREGUARD, wg(up = WgConnection.CONNECT_TIMEOUT_SEC)))
        val stale = WgConnection.of(running, VpnMode.WIREGUARD, wg(handshake = 600, up = 900))
        assertEquals(WgConnKind.NO_RESPONSE, stale.kind)
        assertTrue(stale.text, stale.text.contains("10 мин"))
    }

    @Test
    fun thresholdsFromCore() {
        // AmneziaWG 3 с долгими таймерами: 250 с без нового рукопожатия — ещё норма.
        val long = WgStatus(true, "s", "e", handshakeAgeSec = 250, upSec = 900, rxBytes = 0, txBytes = 0, error = "",
            staleAfterSec = 360, connectTimeoutSec = 30)
        assertEquals(WgConnKind.CONNECTED, kind(running, VpnMode.WIREGUARD, long))
        assertEquals(WgConnKind.NO_RESPONSE, kind(running, VpnMode.WIREGUARD, long.copy(handshakeAgeSec = 361)))
        // Первое рукопожатие: 20 с — ещё «подключается» при таймауте 30 с.
        assertEquals(WgConnKind.CONNECTING, kind(running, VpnMode.WIREGUARD, long.copy(handshakeAgeSec = -1, upSec = 20)))
        // Рукопожатие свежее, но проба ядра без ответа — «не отвечает» сразу.
        assertEquals(WgConnKind.NO_RESPONSE, kind(running, VpnMode.WIREGUARD, long.copy(handshakeAgeSec = 10, responding = false)))
        assertEquals(WgConnKind.CONNECTED, kind(running, VpnMode.WIREGUARD, long.copy(handshakeAgeSec = 10)))
    }

    @Test
    fun noNetworkIsNotConnected() {
        val c = WgConnection.of(running, VpnMode.WIREGUARD, wg(handshake = 5, up = 60), online = false)
        assertEquals(WgConnKind.CONNECTING, c.kind)
        assertTrue(c.text.contains("Нет сети"))
    }

    @Test
    fun errorFromCore() {
        val c = WgConnection.of(running, VpnMode.WIREGUARD, wg(error = "адрес сервера vpn.example.com не найден в DNS"))
        assertEquals(WgConnKind.ERROR, c.kind)
        assertTrue(c.text.contains("vpn.example.com"))
    }
}
