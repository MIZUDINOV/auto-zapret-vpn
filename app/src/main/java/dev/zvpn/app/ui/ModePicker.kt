package dev.zvpn.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import dev.zvpn.vpn.ServiceSettings
import dev.zvpn.vpn.VpnMode
import kotlinx.coroutines.launch

private data class ModeInfo(val title: String, val description: String)

private fun VpnMode.info(services: ServiceSettings = ServiceSettings()): ModeInfo = when (this) {
    VpnMode.WIREGUARD -> ModeInfo(
        "WireGuard",
        "Весь трафик идёт через ваш сервер.",
    )
    VpnMode.DIRECT -> ModeInfo(
        "Обход",
        "Трафик идёт напрямую через провайдера с обходом блокировок. " +
            "Если обход не сработал, показываем ошибку, на сервер не переключаемся.",
    )
    VpnMode.AUTO -> ModeInfo(
        "Авто",
        autoDescription(services),
    )
}

/** Описание «Авто» по включённым сервисам (экран «Сервисы»). */
private fun autoDescription(s: ServiceSettings): String {
    val names = s.enabledNames.joinToString(" и ")
    val rest = if (s.learnAuto) {
        "сначала напрямую с самообучением обхода, при неудаче — через WireGuard"
    } else {
        "через WireGuard"
    }
    return if (names.isEmpty()) {
        "Весь трафик — $rest."
    } else {
        "$names сначала напрямую с обходом, при неудаче — через WireGuard. Остальной трафик — $rest."
    }
}

/** Строка с выбранным режимом под слайдером; нажатие открывает выбор режима. */
@Composable
fun ModeRow(mode: VpnMode, enabled: Boolean, onClick: () -> Unit, modifier: Modifier = Modifier) {
    val colors = MaterialTheme.colorScheme
    Surface(
        onClick = onClick,
        enabled = enabled,
        shape = MaterialTheme.shapes.extraLarge,
        color = colors.surfaceContainerHigh,
        modifier = modifier.fillMaxWidth(),
    ) {
        Row(
            Modifier.padding(start = 24.dp, end = 16.dp, top = 14.dp, bottom = 14.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text("Режим", style = MaterialTheme.typography.labelMedium, color = colors.onSurfaceVariant)
                Text(mode.info().title, style = MaterialTheme.typography.titleMedium)
                if (!enabled) {
                    Text(
                        "Отключите VPN, чтобы сменить режим",
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.onSurfaceVariant,
                    )
                }
            }
            if (enabled) Chevron(Modifier.size(24.dp), colors.onSurfaceVariant)
        }
    }
}

/**
 * Модальный лист выбора режима с описанием каждого режима.
 * Без активного сервера режимы, которым он нужен, недоступны, а под ними — «Добавить сервер».
 */
@Composable
fun ModePickerSheet(
    current: VpnMode,
    hasServer: Boolean,
    services: ServiceSettings,
    onSelect: (VpnMode) -> Unit,
    onAddServer: () -> Unit,
    onDismiss: () -> Unit,
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val scope = rememberCoroutineScope()
    ModalBottomSheet(onDismissRequest = onDismiss, sheetState = sheetState) {
        Column(
            Modifier
                .selectableGroup()
                .padding(bottom = 24.dp),
        ) {
            Text(
                "Режим работы",
                style = MaterialTheme.typography.titleLarge,
                modifier = Modifier.padding(start = 24.dp, end = 24.dp, bottom = 8.dp),
            )
            VpnMode.entries.forEach { m ->
                val info = m.info(services)
                val available = !m.needsServer || hasServer
                Row(
                    Modifier
                        .fillMaxWidth()
                        .selectable(
                            selected = m == current,
                            enabled = available,
                            role = Role.RadioButton,
                            onClick = {
                                onSelect(m)
                                scope.launch { sheetState.hide() }.invokeOnCompletion { onDismiss() }
                            },
                        )
                        .padding(horizontal = 16.dp, vertical = 12.dp),
                    verticalAlignment = Alignment.Top,
                ) {
                    RadioButton(
                        selected = m == current,
                        onClick = null,
                        enabled = available,
                        modifier = Modifier.padding(8.dp),
                    )
                    Column(
                        Modifier
                            .padding(start = 8.dp, top = 6.dp)
                            .alpha(if (available) 1f else 0.5f),
                        verticalArrangement = Arrangement.spacedBy(2.dp),
                    ) {
                        Text(info.title, style = MaterialTheme.typography.titleMedium)
                        Text(
                            info.description,
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        if (!available) {
                            Text(
                                "Нужен сервер WireGuard",
                                style = MaterialTheme.typography.labelLarge,
                                color = MaterialTheme.colorScheme.error,
                            )
                        }
                    }
                }
            }
            if (!hasServer) {
                TextButton(
                    onClick = {
                        scope.launch { sheetState.hide() }.invokeOnCompletion { onDismiss(); onAddServer() }
                    },
                    modifier = Modifier.padding(start = 64.dp),
                ) { Text("Добавить сервер WireGuard") }
            }
        }
    }
}
