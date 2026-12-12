package dev.zvpn.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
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
import dev.zvpn.vpn.VpnController
import dev.zvpn.vpn.VpnStatus

/**
 * Единственный экран приложения (по ТЗ).
 * Сверху статус; слайдер включения и выбор режима — ниже центра, под большой палец;
 * внизу импорт WireGuard-конфига, журнал и сведения о ядре.
 */
@Composable
fun MainScreen(onConnect: () -> Unit, onDisconnect: () -> Unit) {
    val status by VpnController.status.collectAsStateWithLifecycle()
    val mode by VpnController.mode.collectAsStateWithLifecycle()
    val coreInfo = remember { NativeCore.version to NativeCore.probeKernel() }
    var modeSheetOpen by rememberSaveable { mutableStateOf(false) }

    val loading = status is VpnStatus.Starting
    val active = status is VpnStatus.Running || loading
    val canChangeMode = status is VpnStatus.Stopped || status is VpnStatus.Error

    Scaffold(topBar = { TopAppBar(title = { Text("ZVPN") }) }) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(horizontal = 16.dp, vertical = 8.dp),
        ) {
            StatusCard(status)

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

            Spacer(Modifier.weight(0.4f))

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = {}, enabled = false, modifier = Modifier.weight(1f)) {
                    Text("Импорт WG")
                }
                OutlinedButton(onClick = {}, enabled = false, modifier = Modifier.weight(1f)) {
                    Text("Журнал")
                }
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

    if (modeSheetOpen) {
        ModePickerSheet(
            current = mode,
            onSelect = VpnController::setMode,
            onDismiss = { modeSheetOpen = false },
        )
    }
}

@Composable
private fun StatusCard(status: VpnStatus) {
    val (title, subtitle) = when (status) {
        VpnStatus.Stopped -> "Отключено" to "VPN не активен"
        VpnStatus.Starting -> "Подключение…" to "Запуск сервиса"
        is VpnStatus.Running -> "Подключено" to "Скелет: TUN поднят, трафик пока не перехватывается"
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
        }
    }
}
