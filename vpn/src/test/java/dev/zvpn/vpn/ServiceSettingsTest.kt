package dev.zvpn.vpn

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ServiceSettingsTest {
    private fun JSONObject.svc(name: String) = getJSONObject("services").getJSONObject(name)

    @Test
    fun defaultsGiveBothServicesAndNoLearning() {
        val o = ServiceSettings.coreOverrides(ServiceSettings(), null, VpnMode.AUTO)
        assertTrue(o.svc("youtube").getBoolean("enabled"))
        assertTrue(o.svc("instagram").getBoolean("enabled"))
        assertFalse(o.getBoolean("learnAuto"))
        assertEquals("auto", o.getString("mode"))
    }

    @Test
    fun userSettingsReachCore() {
        val o = ServiceSettings.coreOverrides(
            ServiceSettings(youtube = true, instagram = false, learnAuto = true), null, VpnMode.AUTO,
        )
        // Порядок ключей в JVM-реализации org.json не задан — сравниваем по полям.
        assertEquals(setOf("services", "learnAuto", "mode"), o.keys().asSequence().toSet())
        assertEquals(setOf("youtube", "instagram"), o.getJSONObject("services").keys().asSequence().toSet())
        assertTrue(o.svc("youtube").getBoolean("enabled"))
        assertFalse(o.svc("instagram").getBoolean("enabled"))
        assertTrue(o.getBoolean("learnAuto"))
        assertEquals("auto", o.getString("mode"))
    }

    @Test
    fun debugWinsButKeepsUserFieldsAndModeIsLast() {
        val debug = JSONObject(
            """{"mode":"wireguard","learnAuto":false,
               "services":{"youtube":{"route":"bypass"},"instagram":{"enabled":true}},
               "debug":{"failBypass":{"youtube:video":"stall"}}}""",
        )
        val o = ServiceSettings.coreOverrides(
            ServiceSettings(youtube = false, instagram = false, learnAuto = true), debug, VpnMode.DIRECT,
        )
        // Вложенные объекты сливаются: «enabled» пользователя остаётся рядом с «route» отладки.
        assertFalse(o.svc("youtube").getBoolean("enabled"))
        assertEquals("bypass", o.svc("youtube").getString("route"))
        // Совпавшие поля — за отладкой.
        assertTrue(o.svc("instagram").getBoolean("enabled"))
        assertFalse(o.getBoolean("learnAuto"))
        assertEquals("stall", o.getJSONObject("debug").getJSONObject("failBypass").getString("youtube:video"))
        // Режим — всегда выбранный, а не из отладки.
        assertEquals("direct", o.getString("mode"))
        // Отладочные правки не портятся слиянием.
        assertFalse(debug.getJSONObject("services").getJSONObject("youtube").has("enabled"))
    }

    @Test
    fun enabledNamesForCaptions() {
        assertEquals(listOf("YouTube", "Instagram"), ServiceSettings().enabledNames)
        assertEquals(listOf("Instagram"), ServiceSettings(youtube = false).enabledNames)
        assertEquals(emptyList<String>(), ServiceSettings(youtube = false, instagram = false).enabledNames)
    }
}
