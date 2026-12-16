package dev.zvpn.vpn

import dev.zvpn.core.WgParseResult
import java.io.File
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.util.UUID
import org.json.JSONArray
import org.json.JSONObject

/**
 * Сервер WireGuard/AmneziaWG в списке. Ключей здесь нет — они только в файле конфига.
 * [protocol] — «WireGuard» или «AmneziaWG …»; пусто у записей, сохранённых до AmneziaWG.
 */
data class WgServer(val id: String, val name: String, val endpoint: String, val addedAt: Long, val protocol: String = "") {
    /** Подпись под именем: адрес и, если есть маскировка, протокол. */
    val subtitle: String get() = if (protocol.startsWith("AmneziaWG")) "$endpoint · $protocol" else endpoint
}

/** Список серверов и активный (null — сервер не выбран, WireGuard выключен). */
data class WgState(val servers: List<WgServer> = emptyList(), val activeId: String? = null) {
    val active: WgServer? get() = servers.firstOrNull { it.id == activeId }
}

/** Конфиг не принят: [result] — замечания ядра (номера строк и тексты). */
class WgInvalidConfigException(val result: WgParseResult) :
    IllegalArgumentException(result.errors.firstOrNull()?.message ?: "конфиг не принят")

/**
 * Конфиги WireGuard на диске: [dir]/<id>.conf (как импортированы, байт в байт)
 * и [dir]/index.json (имена, порядок, активный). Каталог — noBackupFilesDir:
 * закрытые ключи не уходят в облачную копию.
 *
 * [validate] — проверка ядром (NativeCore.parseWireGuard); в тестах — подмена.
 * Методы синхронизированы: их зовут и UI, и сервис.
 */
class WgStore(private val dir: File, private val validate: (ByteArray) -> WgParseResult) {
    private val index = File(dir, "index.json")

    @Volatile var state: WgState = load()
        private set

    /** Проверяет и сохраняет конфиг. Первый сервер сразу становится активным. */
    @Synchronized
    fun add(name: String, conf: ByteArray, now: Long = System.currentTimeMillis()): WgServer {
        val result = validate(conf)
        if (!result.ok) throw WgInvalidConfigException(result)
        dir.mkdirs()
        val server = WgServer(
            id = UUID.randomUUID().toString(),
            name = uniqueName(name),
            endpoint = result.summary?.endpoint.orEmpty(),
            addedAt = now,
            protocol = result.summary?.protocol.orEmpty(),
        )
        writeAtomic(confFile(server.id), conf)
        val s = state
        save(WgState(s.servers + server, s.activeId ?: server.id))
        return server
    }

    @Synchronized
    fun rename(id: String, name: String) {
        val s = state
        val others = s.servers.filter { it.id != id }
        save(s.copy(servers = s.servers.map { if (it.id == id) it.copy(name = uniqueName(name, others)) else it }))
    }

    /** Удаляет сервер; если он был активным — активного больше нет. */
    @Synchronized
    fun delete(id: String) {
        val s = state
        save(WgState(s.servers.filter { it.id != id }, s.activeId.takeIf { it != id }))
        confFile(id).delete()
    }

    @Synchronized
    fun setActive(id: String?) {
        val s = state
        require(id == null || s.servers.any { it.id == id }) { "нет сервера $id" }
        save(s.copy(activeId = id))
    }

    /** Байты конфига активного сервера или null. */
    fun activeConfig(): Pair<WgServer, ByteArray>? {
        val server = state.active ?: return null
        val bytes = runCatching { confFile(server.id).readBytes() }.getOrNull() ?: return null
        return server to bytes
    }

    /** Имя без повторов среди [among]: «Дом», «Дом (2)», «Дом (3)». Пустое — «Сервер N». */
    fun uniqueName(wanted: String, among: List<WgServer> = state.servers): String {
        val base = wanted.trim().replace(Regex("\\s+"), " ").take(MAX_NAME).ifEmpty {
            var n = among.size + 1
            while (among.any { it.name.equals("Сервер $n", ignoreCase = true) }) n++
            return "Сервер $n"
        }
        if (among.none { it.name.equals(base, ignoreCase = true) }) return base
        var n = 2
        while (among.any { it.name.equals("$base ($n)", ignoreCase = true) }) n++
        return "$base ($n)"
    }

    private fun confFile(id: String) = File(dir, "$id.conf")

    private fun save(s: WgState) {
        val arr = JSONArray()
        s.servers.forEach {
            arr.put(
                JSONObject().put("id", it.id).put("name", it.name).put("endpoint", it.endpoint)
                    .put("addedAt", it.addedAt).put("protocol", it.protocol),
            )
        }
        val json = JSONObject().put("servers", arr).put("activeId", s.activeId ?: JSONObject.NULL)
        dir.mkdirs()
        writeAtomic(index, json.toString(2).toByteArray())
        state = s
    }

    private fun load(): WgState {
        if (!index.exists()) return WgState()
        return try {
            val o = JSONObject(index.readText())
            val arr = o.getJSONArray("servers")
            val servers = (0 until arr.length()).map { i ->
                val s = arr.getJSONObject(i)
                WgServer(s.getString("id"), s.getString("name"), s.optString("endpoint"), s.optLong("addedAt"), s.optString("protocol"))
            }.filter { confFile(it.id).exists() } // конфиг потерян — сервер не показываем
            val active = o.optString("activeId").takeIf { id -> servers.any { it.id == id } }
            WgState(servers, active)
        } catch (e: Exception) {
            // Битый индекс не должен ронять приложение; файл оставляем для разбора.
            index.renameTo(File(dir, "index.json.bad"))
            WgState()
        }
    }

    private fun writeAtomic(target: File, bytes: ByteArray) {
        val tmp = File(target.parentFile, "${target.name}.tmp")
        tmp.writeBytes(bytes)
        Files.move(tmp.toPath(), target.toPath(), StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
    }

    companion object {
        const val MAX_NAME = 40
    }
}
