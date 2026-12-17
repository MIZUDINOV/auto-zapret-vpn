package dev.zvpn.vpn

import org.json.JSONObject

/**
 * Настройки сервисов, которые пользователь меняет на экране «Сервисы».
 * [youtube], [instagram] — включён ли профиль сервиса (обход, в «Авто» при неудаче — сервер).
 * [learnAuto] — в «Авто» прочие сайты и приложения сначала идут напрямую
 * с самообучением обхода, а не через сервер (по ТЗ по умолчанию — через сервер).
 */
data class ServiceSettings(
    val youtube: Boolean = true,
    val instagram: Boolean = true,
    val learnAuto: Boolean = false,
) {
    /** Названия включённых сервисов для подписей. */
    val enabledNames: List<String>
        get() = buildList {
            if (youtube) add("YouTube")
            if (instagram) add("Instagram")
        }

    /** Правки настроек ядра (JSON policy.Overrides) из этих настроек. */
    fun toOverrides(): JSONObject = JSONObject()
        .put(
            "services",
            JSONObject()
                .put("youtube", JSONObject().put("enabled", youtube))
                .put("instagram", JSONObject().put("enabled", instagram)),
        )
        .put("learnAuto", learnAuto)

    companion object {
        /**
         * Итоговые правки для ядра: настройки пользователя, поверх — отладочные
         * правки (они главнее), поверх всего — режим.
         */
        fun coreOverrides(settings: ServiceSettings, debug: JSONObject?, mode: VpnMode): JSONObject {
            val o = settings.toOverrides()
            if (debug != null) deepMerge(o, debug)
            return o.put("mode", mode.core)
        }

        /** Накладывает [src] на [dst]: вложенные объекты сливаются, остальное заменяется. */
        internal fun deepMerge(dst: JSONObject, src: JSONObject): JSONObject {
            for (key in src.keys()) {
                val v = src.get(key)
                val cur = dst.opt(key)
                if (v is JSONObject && cur is JSONObject) {
                    deepMerge(cur, v)
                } else {
                    dst.put(key, if (v is JSONObject) JSONObject(v.toString()) else v)
                }
            }
            return dst
        }
    }
}
