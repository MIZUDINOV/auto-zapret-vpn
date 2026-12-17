package dev.zvpn.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.zvpn.core.NativeCore
import dev.zvpn.vpn.ServiceSettings
import dev.zvpn.vpn.Traffic
import dev.zvpn.vpn.VpnController
import dev.zvpn.vpn.VpnMode
import dev.zvpn.vpn.VpnStatus
import dev.zvpn.vpn.WgConnection
import dev.zvpn.vpn.WgServer

/**
 * Единственный экран приложения (по ТЗ).
 * Сверху статус; слайдер включения, режим и сервер WireGuard — ниже центра, под
 * большой палец; внизу журнал и сведения о ядре.
 */
@Composable
fun MainScreen(onConnect: () -> Unit, onDisconnect: () -> Unit, onShareJournal: () -> Unit) {
    val status by VpnController.status.collectAsStateWithLifecycle()
    val mode by VpnController.mode.collectAsStateWithLifecycle()
    val traffic by VpnController.traffic.collectAsStateWithLifecycle()
    val wg by VpnController.wireGuard.collectAsStateWithLifecycle()
    val services by VpnController.services.collectAsStateWithLifecycle()
    val coreInfo = remember { NativeCore.version to NativeCore.probeKernel() }
    var modeSheetOpen by rememberSaveable { mutableStateOf(false) }
    var serversOpen by rememberSaveable { mutableStateOf(false) }
    var servicesOpen by rememberSaveable { mutableStateOf(false) }
    var addServerOpen by rememberSaveable { mutableStateOf(false) }
    var journalOpen by rememberSaveable { mutableStateOf(false) }

    val loading = status is VpnStatus.Starting
    val active = status is VpnStatus.Running || loading
    val canChangeMode = status is VpnStatus.Stopped || status is VpnStatus.Error
    val online by VpnController.online.collectAsStateWithLifecycle()
    val conn = WgConnection.of(status, mode, traffic?.wg, online)

    Scaffold(topBar = { TopAppBar(title = { Text("ZVPN") }) }) { padding ->
        // Прокрутка: в альбомной ориентации или с длинной карточкой статуса экран
        // не помещается. Не меньше высоты окна — веса распределяют свободное место,
        // как без прокрутки.
        BoxWithConstraints(Modifier.fillMaxSize().padding(padding)) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .heightIn(min = maxHeight)
                .padding(horizontal = 16.dp, vertical = 8.dp),
        ) {
            StatusCard(status, mode, wg.active, services, conn, traffic)

            // Слайдер и режим опущены ниже центра экрана.
            Spacer(Modifier.weight(1f))

            PowerSlider(
                checked = active,
                loading = loading,
                onCheckedChange = { on -> if (on) onConnect() else onDisconnect() },
                settleKey = status,
            )
            Spacer(Modifier.height(12.dp))
            ModeRow(mode = mode, enabled = canChangeMode, onClick = { modeSheetOpen = true })
            Spacer(Modifier.height(8.dp))
            ServerRow(
                server = wg.active,
                conn = conn,
                onClick = { if (wg.servers.isEmpty()) addServerOpen = true else serversOpen = true },
            )
            Spacer(Modifier.height(8.dp))
            ServicesRow(settings = services, onClick = { servicesOpen = true })

            Spacer(Modifier.weight(0.4f))

            OutlinedButton(onClick = { journalOpen = true }, modifier = Modifier.fillMaxWidth()) {
                Text("Журнал")
            }
            Spacer(Modifier.height(8.dp))
            Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)) {
                Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text("Ядро: ${coreInfo.first}", style = MaterialTheme.typography.labelSmall)
                    Text(
                        coreInfo.second,
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }
        }
    }

    if (modeSheetOpen) {
        ModePickerSheet(
            current = mode,
            hasServer = wg.active != null,
            services = services,
            onSelect = VpnController::setMode,
            onAddServer = { addServerOpen = true },
            onDismiss = { modeSheetOpen = false },
        )
    }
    if (serversOpen) {
        ServersSheet(state = wg, activeConn = conn, onAdd = { addServerOpen = true }, onDismiss = { serversOpen = false })
    }
    if (servicesOpen) {
        ServicesSheet(settings = services, onDismiss = { servicesOpen = false })
    }
    if (addServerOpen) {
        AddServerDialog(onDismiss = { addServerOpen = false })
    }
    if (journalOpen) {
        JournalSheet(onShare = onShareJournal, onDismiss = { journalOpen = false })
    }
}

@Composable
private fun StatusCard(
    status: VpnStatus,
    mode: VpnMode,
    server: WgServer?,
    services: ServiceSettings,
    conn: WgConnection,
    traffic: Traffic?,
) {
    val (title, subtitle) = when (status) {
        VpnStatus.Stopped -> "Отключено" to "VPN не активен"
        VpnStatus.Starting -> "Подключение…" to "Запуск ядра"
        is VpnStatus.Running -> "Подключено" to routeText(mode, server, services)
        is VpnStatus.Error -> "Ошибка" to status.message
    }
    val container = when (status) {
        is VpnStatus.Running -> MaterialTheme.colorScheme.primaryContainer
        is VpnStatus.Error -> MaterialTheme.colorScheme.errorContainer
        else -> MaterialTheme.colorScheme.surfaceContainer
    }
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = container),
    ) {
        Column(Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(title, style = MaterialTheme.typography.headlineMedium)
            Text(subtitle, style = MaterialTheme.typography.bodyMedium)
            if (status is VpnStatus.Running && mode.needsServer && server != null) {
                WgConnectionLine(conn, Modifier.padding(top = 4.dp))
            }
            // ТЗ: в режиме «Обход» неудача обхода — ошибка на экране, без скрытого перехода на сервер.
            val down = traffic?.stats?.bypassDown.orEmpty()
            if (status is VpnStatus.Running && mode == VpnMode.DIRECT && down.isNotEmpty()) BypassDownNote(down)
            if (status is VpnStatus.Running && traffic != null) TrafficInfo(traffic)
        }
    }
}

private fun routeText(mode: VpnMode, server: WgServer?, services: ServiceSettings): String {
    val name = server?.let { "«${it.name}»" } ?: "сервер"
    return when (mode) {
        VpnMode.DIRECT -> "Обход: напрямую через провайдера"
        VpnMode.WIREGUARD -> "Весь трафик через $name"
        VpnMode.AUTO -> {
            val rest = if (services.learnAuto) "сначала напрямую" else "через $name"
            when (val names = services.enabledNames.joinToString(" и ")) {
                "" -> "Авто: весь трафик $rest"
                else -> "Авто: $names с обходом, остальное $rest"
            }
        }
    }
}


@Composable
private fun BypassDownNote(groups: List<String>) {
    Surface(
        color = MaterialTheme.colorScheme.errorContainer,
        contentColor = MaterialTheme.colorScheme.onErrorContainer,
        shape = MaterialTheme.shapes.medium,
        modifier = Modifier.fillMaxWidth().padding(top = 8.dp),
    ) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text("Обход не работает в этой сети", style = MaterialTheme.typography.titleSmall)
            Text(bypassDownText(groups), style = MaterialTheme.typography.bodyMedium)
            Text(
                "В режиме «Обход» на сервер не переключаемся. Чтобы при неудаче обхода трафик шёл через сервер, выберите режим «Авто».",
                style = MaterialTheme.typography.bodySmall,
            )
        }
    }
}

/** «YouTube·video», «YouTube·api» → «YouTube: видео, лента и поиск». */
internal fun bypassDownText(groups: List<String>): String =
    groups.groupBy({ it.substringBefore('·') }, { groupTitle(it.substringAfter('·', "")) })
        .entries.joinToString("; ") { (svc, gs) -> "$svc: ${gs.distinct().joinToString(", ")}" }

private fun groupTitle(id: String): String = when (id) {
    "video" -> "видео"
    "api" -> "лента и поиск"
    "img" -> "картинки"
    "main" -> "основное"
    "cdn" -> "фото и видео"
    "aux" -> "вспомогательное"
    "other", "" -> "прочее"
    else -> id
}

/** Скорость считает сервис (раз в секунду), здесь только показ. */
@Composable
private fun TrafficInfo(t: Traffic) {
    val s = t.stats
    Spacer(Modifier.height(8.dp))
    Text(
        "↓ ${formatBytes(t.downPerSec)}/с   ↑ ${formatBytes(t.upPerSec)}/с",
        style = MaterialTheme.typography.titleMedium,
    )
    Text(
        "Напрямую ↓ ${formatBytes(s.directDown)} ↑ ${formatBytes(s.directUp)} · " +
            "через сервер ↓ ${formatBytes(s.serverDown)} ↑ ${formatBytes(s.serverUp)}",
        style = MaterialTheme.typography.bodySmall,
    )
    Text(
        buildString {
            append("Соединений TCP ${s.tcpActive}, UDP ${s.udpActive}")
            if (s.dialErrors > 0) append(" · не подключились ${s.dialErrors}")
            if (s.dnsFailures > 0) append(" · сбоев DNS ${s.dnsFailures}")
            if (s.networkResets > 0) append(" · смен сети ${s.networkResets}")
        },
        style = MaterialTheme.typography.bodySmall,
    )
    // AUTO: переходы с обхода на сервер (ТЗ: «переход через сервер виден в диагностике»).
    if (s.autoFallbackConns > 0 || s.autoFallbackOn > 0 || s.keptOnNetChange > 0) {
        Text(
            buildString {
                append("Переходов на сервер ${s.autoFallbackConns}")
                if (s.autoSwitchN > 0) append(" (в среднем за ${s.autoSwitchMsSum / s.autoSwitchN} мс)")
                if (s.autoNodesNow > 0) append(" · узлов через сервер ${s.autoNodesNow}")
                if (s.autoFallbackNow > 0) append(" · сейчас через сервер групп ${s.autoFallbackNow}")
                if (s.autoRecoverN > 0) {
                    append(" · восстановление: в среднем ${s.autoRecoverMsSum / s.autoRecoverN} мс, худшее ${s.autoRecoverMsMax} мс")
                }
                if (s.autoFallbackOn > 0) append(" · уходило групп ${s.autoFallbackOn}, вернулось ${s.autoFallbackOff}")
                if (s.keptOnNetChange > 0) append(" · без разрыва при смене сети ${s.keptOnNetChange}")
            },
            style = MaterialTheme.typography.bodySmall,
        )
    }
}

internal fun formatBytes(b: Long): String = when {
    b >= 1L shl 30 -> "%.2f ГБ".format(b / (1L shl 30).toDouble())
    b >= 1L shl 20 -> "%.1f МБ".format(b / (1L shl 20).toDouble())
    b >= 1L shl 10 -> "%.0f КБ".format(b / (1L shl 10).toDouble())
    else -> "$b Б"
}
