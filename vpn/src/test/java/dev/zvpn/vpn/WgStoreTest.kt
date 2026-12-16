package dev.zvpn.vpn

import dev.zvpn.core.WgIssue
import dev.zvpn.core.WgParseResult
import dev.zvpn.core.WgSummary
import java.io.File
import java.nio.file.Files
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test

class WgStoreTest {
    private lateinit var dir: File

    /** «Ядро» для тестов: конфиг верный, если начинается с [Interface]. */
    private val validate: (ByteArray) -> WgParseResult = { bytes ->
        val text = String(bytes)
        if (text.startsWith("[Interface]")) {
            WgParseResult(true, emptyList(), WgSummary(text.lines()[1], emptyList(), emptyList(), 1, 1420, true))
        } else {
            WgParseResult(false, listOf(WgIssue(1, true, "плохой конфиг")), null)
        }
    }

    private fun conf(endpoint: String) = "[Interface]\n$endpoint\n".toByteArray()

    @Before
    fun setUp() {
        dir = Files.createTempDirectory("wgstore").toFile().resolve("wg")
    }

    private fun store() = WgStore(dir, validate)

    @Test
    fun firstServerBecomesActiveAndSurvivesReload() {
        val s = store()
        val a = s.add("Amsterdam", conf("a.example:51820"))
        val b = s.add("Home", conf("b.example:51820"))
        assertEquals(a.id, s.state.activeId)
        assertEquals("a.example:51820", a.endpoint)

        val reloaded = store()
        assertEquals(listOf("Amsterdam", "Home"), reloaded.state.servers.map { it.name })
        assertEquals(a.id, reloaded.state.activeId)
        assertArrayEquals(conf("a.example:51820"), reloaded.activeConfig()!!.second)

        reloaded.setActive(b.id)
        assertEquals(b.id, store().state.activeId)
    }

    @Test
    fun invalidConfigIsRejectedWithIssues() {
        val s = store()
        try {
            s.add("x", "garbage".toByteArray())
            fail("must reject")
        } catch (e: WgInvalidConfigException) {
            assertEquals("плохой конфиг", e.message)
            assertEquals(1, e.result.errors.single().line)
        }
        assertTrue(s.state.servers.isEmpty())
    }

    @Test
    fun deletingActiveClearsActiveAndFile() {
        val s = store()
        val a = s.add("A", conf("a:1"))
        s.add("B", conf("b:1"))
        s.delete(a.id)
        assertNull(s.state.activeId)
        assertFalse(File(dir, "${a.id}.conf").exists())
        assertEquals(listOf("B"), store().state.servers.map { it.name })
        assertNull(s.activeConfig())
    }

    @Test
    fun namesAreUniqueAndDefaulted() {
        val s = store()
        s.add("Дом", conf("a:1"))
        assertEquals("дом (2)", s.add(" дом ", conf("b:1")).name) // регистр — как ввёл пользователь, повтор — без учёта регистра
        assertEquals("Дом (3)", s.add("Дом", conf("c:1")).name)
        assertEquals("Сервер 4", s.add("   ", conf("d:1")).name)
        val first = s.state.servers.first()
        s.rename(first.id, "Дом") // своё же имя не считается повтором
        assertEquals("Дом", s.state.servers.first().name)
        assertEquals(WgStore.MAX_NAME, s.uniqueName("x".repeat(100)).length)
    }

    @Test
    fun protocolIsStoredAndShown() {
        val amnezia: (ByteArray) -> WgParseResult = {
            WgParseResult(true, emptyList(), WgSummary("a.example:443", emptyList(), emptyList(), 1, 1280, true, "AmneziaWG 3.1"))
        }
        val a = WgStore(dir, amnezia).add("AWG", conf("x"))
        assertEquals("a.example:443 · AmneziaWG 3.1", a.subtitle)
        val reloaded = store().state.servers.single()
        assertEquals("AmneziaWG 3.1", reloaded.protocol)
        // Обычный WireGuard и старые записи без протокола — только адрес.
        assertEquals("b:1", WgServer("1", "n", "b:1", 0, "WireGuard").subtitle)
        assertEquals("b:1", WgServer("1", "n", "b:1", 0).subtitle)
    }

    @Test
    fun corruptIndexStartsEmpty() {
        dir.mkdirs()
        File(dir, "index.json").writeText("{not json")
        val s = store()
        assertTrue(s.state.servers.isEmpty())
        assertTrue(File(dir, "index.json.bad").exists())
        s.add("A", conf("a:1")) // и дальше работает
        assertEquals(1, store().state.servers.size)
    }

    @Test
    fun serverWithMissingFileIsHidden() {
        val s = store()
        val a = s.add("A", conf("a:1"))
        File(dir, "${a.id}.conf").delete()
        val reloaded = store()
        assertTrue(reloaded.state.servers.isEmpty())
        assertNull(reloaded.state.activeId)
    }
}
