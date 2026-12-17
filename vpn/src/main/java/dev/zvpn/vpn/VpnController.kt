package dev.zvpn.vpn

import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.net.VpnService
import androidx.core.content.ContextCompat
import androidx.core.content.edit
import dev.zvpn.core.CoreStats
import dev.zvpn.core.Journal
import dev.zvpn.core.NativeCore
import dev.zvpn.core.WgStatus
import java.io.File
import org.json.JSONException
import org.json.JSONObject
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/** Режимы работы из ТЗ. [core] — имя режима в настройках ядра (policy.Mode). */
enum class VpnMode(val core: String, val needsServer: Boolean) {
    WIREGUARD("wireguard", true),
    DIRECT("direct", false),
    AUTO("auto", true),
}

sealed interface VpnStatus {
    data object Stopped : VpnStatus
    data object Starting : VpnStatus
    data class Running(val since: Long) : VpnStatus
    data class Error(val message: String) : VpnStatus
}

/**
 * Счётчики ядра и скорость за последнюю секунду.
 * [atNanos] меняется при каждом опросе, поэтому нулевая скорость тоже доходит до UI.
 * [wg] — состояние WireGuard, если он поднят.
 */
data class Traffic(val stats: CoreStats, val downPerSec: Long, val upPerSec: Long, val atNanos: Long, val wg: WgStatus? = null)

/**
 * Связь UI с VPN-сервисом внутри одного процесса.
 * UI читает [status], [traffic], [mode], [services] и [wireGuard], а управляет через методы ниже.
 * Методы работы с серверами пишут файлы — звать их не из главного потока.
 */
object VpnController {
    private val _status = MutableStateFlow<VpnStatus>(VpnStatus.Stopped)
    val status: StateFlow<VpnStatus> = _status.asStateFlow()

    private val _traffic = MutableStateFlow<Traffic?>(null)

    /** Обновляется раз в секунду, пока VPN работает и кто-то подписан (экран открыт). */
    val traffic: StateFlow<Traffic?> = _traffic.asStateFlow()
    internal val trafficSubscribers get() = _traffic.subscriptionCount

    private val _mode = MutableStateFlow(VpnMode.DIRECT)
    val mode: StateFlow<VpnMode> = _mode.asStateFlow()

    private val _online = MutableStateFlow(true)

    /** Есть ли физическая сеть под VPN (пока VPN работает). */
    val online: StateFlow<Boolean> = _online.asStateFlow()

    private val _services = MutableStateFlow(ServiceSettings())

    /** Настройки сервисов (экран «Сервисы»); меняются и при работающем VPN. */
    val services: StateFlow<ServiceSettings> = _services.asStateFlow()

    private val _wireGuard = MutableStateFlow(WgState())

    /** Серверы WireGuard и активный. */
    val wireGuard: StateFlow<WgState> = _wireGuard.asStateFlow()

    @Volatile private var store: WgStore? = null

    /** Отладочные правки настроек ядра (DebugReceiver), только в памяти: режим кладётся поверх. */
    @Volatile private var debugOverrides: JSONObject? = null
    @Volatile private var prefs: SharedPreferences? = null

    /** Инициализация ядра, журнала, списка серверов и режима; безопасно вызывать много раз. */
    fun init(context: Context) {
        val app = context.applicationContext
        NativeCore.init(app)
        if (store != null) return
        synchronized(this) {
            if (store != null) return
            val s = WgStore(File(app.noBackupFilesDir, "wg"), NativeCore::parseWireGuard)
            val p = app.getSharedPreferences("vpn", Context.MODE_PRIVATE)
            _wireGuard.value = s.state
            val saved = p.getString(KEY_MODE, null)?.let { runCatching { VpnMode.valueOf(it) }.getOrNull() }
            // Без сервера режимы WireGuard и Авто невозможны — тогда «Обход».
            _mode.value = saved?.takeIf { !it.needsServer || s.state.active != null } ?: VpnMode.DIRECT
            _services.value = ServiceSettings(
                youtube = p.getBoolean(KEY_SVC_YOUTUBE, true),
                instagram = p.getBoolean(KEY_SVC_INSTAGRAM, true),
                learnAuto = p.getBoolean(KEY_LEARN_AUTO, false),
            )
            prefs = p
            store = s
        }
    }

    private fun store(): WgStore = checkNotNull(store) { "VpnController.init не вызван" }

    /** Режим, которому нужен сервер, без активного сервера не выбирается. */
    fun setMode(mode: VpnMode) {
        if (mode.needsServer && _wireGuard.value.active == null) return
        if (_mode.value == mode) return
        _mode.value = mode
        prefs?.edit { putString(KEY_MODE, mode.name) }
        Journal.i("режим → $mode")
        CoreSession.reconfigure()
    }

    /** Сохраняет настройки сервисов; при работающем VPN ядро применяет их на ходу. */
    fun setServices(settings: ServiceSettings) {
        if (_services.value == settings) return
        _services.value = settings
        prefs?.edit {
            putBoolean(KEY_SVC_YOUTUBE, settings.youtube)
            putBoolean(KEY_SVC_INSTAGRAM, settings.instagram)
            putBoolean(KEY_LEARN_AUTO, settings.learnAuto)
        }
        Journal.i("сервисы → $settings")
        CoreSession.reconfigure()
    }

    fun setYouTube(on: Boolean) = setServices(_services.value.copy(youtube = on))

    fun setInstagram(on: Boolean) = setServices(_services.value.copy(instagram = on))

    fun setLearnAuto(on: Boolean) = setServices(_services.value.copy(learnAuto = on))

    /**
     * Проверяет и сохраняет конфиг. При ошибке — [WgInvalidConfigException] с замечаниями.
     * Первый сервер сразу становится активным.
     */
    fun addServer(name: String, conf: ByteArray): WgServer {
        val wasActive = _wireGuard.value.activeId
        val server = store().add(name, conf)
        _wireGuard.value = store().state
        Journal.i("WireGuard: добавлен сервер «${server.name}» (${server.endpoint})")
        if (wasActive == null) CoreSession.reconfigure()
        return server
    }

    fun renameServer(id: String, name: String) {
        store().rename(id, name)
        _wireGuard.value = store().state
    }

    fun deleteServer(id: String) {
        val wasActive = _wireGuard.value.activeId == id
        val name = _wireGuard.value.servers.firstOrNull { it.id == id }?.name
        store().delete(id)
        _wireGuard.value = store().state
        Journal.i("WireGuard: удалён сервер «$name»")
        if (wasActive) onActiveGone()
    }

    /** Выбор активного сервера (null — выключить WireGuard). */
    fun setActiveServer(id: String?) {
        if (_wireGuard.value.activeId == id) return
        store().setActive(id)
        _wireGuard.value = store().state
        Journal.i("WireGuard: активный сервер → ${_wireGuard.value.active?.let { "«${it.name}» (${it.endpoint})" } ?: "нет"}")
        if (id == null) onActiveGone() else CoreSession.reconfigure()
    }

    /** Можно ли сейчас остаться без активного сервера (в режиме с сервером при включённом VPN — нет). */
    fun canDropServer(): Boolean =
        !_mode.value.needsServer || _status.value is VpnStatus.Stopped || _status.value is VpnStatus.Error

    /** Сервера больше нет: режим, которому он нужен, сменяется на «Обход». */
    private fun onActiveGone() {
        if (_mode.value.needsServer) {
            _mode.value = VpnMode.DIRECT
            prefs?.edit { putString(KEY_MODE, VpnMode.DIRECT.name) }
            Journal.i("режим → DIRECT: активного сервера WireGuard больше нет")
        }
        CoreSession.reconfigure()
    }

    /**
     * Передаёт ядру активный конфиг, режим и настройки сервисов. Зовётся из очереди [CoreSession]
     * (перед запуском и при изменениях). Возвращает текст ошибки или null.
     */
    internal fun applyToCore(): String? {
        val active = store?.activeConfig()
        val mode = _mode.value.takeIf { !it.needsServer || active != null } ?: VpnMode.DIRECT
        val wgErr = NativeCore.setWireGuard(active?.second, active?.first?.name.orEmpty())
        val overrides = ServiceSettings.coreOverrides(_services.value, debugOverrides, mode)
        val cfgErr = NativeCore.configure(overrides.toString(), wireGuardAvailable = active != null)
        return wgErr ?: cfgErr
    }

    /**
     * Отладка: правки настроек ядра (JSON policy.Overrides) поверх умолчаний. Живут
     * до перезапуска приложения; режим берётся выбранный. Применяются в очереди
     * [CoreSession], как и всё остальное. Возвращает ошибку разбора JSON или null.
     */
    fun debugConfigure(json: String): String? {
        val o = try {
            JSONObject(json)
        } catch (e: JSONException) {
            return e.message ?: "не JSON"
        }
        o.remove("mode")
        debugOverrides = o
        CoreSession.reconfigure()
        return null
    }

    /** Intent системного диалога согласия на VPN или null, если согласие уже есть. */
    fun prepare(context: Context): Intent? = VpnService.prepare(context)

    fun start(context: Context) {
        _status.value = VpnStatus.Starting
        val intent = Intent(context, ZVpnService::class.java).setAction(ZVpnService.ACTION_START)
        ContextCompat.startForegroundService(context, intent)
    }

    fun stop(context: Context) {
        val intent = Intent(context, ZVpnService::class.java).setAction(ZVpnService.ACTION_STOP)
        context.startService(intent)
    }

    /** Ошибка, возникшая до запуска сервиса (например, отказ в согласии на VPN). */
    fun reportError(message: String) {
        _status.value = VpnStatus.Error(message)
    }

    internal fun update(status: VpnStatus) {
        _status.value = status
    }

    internal fun updateOnline(online: Boolean) {
        _online.value = online
    }

    internal fun updateTraffic(traffic: Traffic?) {
        _traffic.value = traffic
    }

    private const val KEY_MODE = "mode"
    private const val KEY_SVC_YOUTUBE = "svc_youtube"
    private const val KEY_SVC_INSTAGRAM = "svc_instagram"
    private const val KEY_LEARN_AUTO = "learn_auto"
}
