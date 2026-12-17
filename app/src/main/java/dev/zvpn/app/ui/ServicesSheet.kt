package dev.zvpn.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import dev.zvpn.vpn.ServiceSettings
import dev.zvpn.vpn.VpnController

/** «YouTube, Instagram · прочие: через сервер» — кратко для строки на главном экране. */
internal fun servicesSummary(s: ServiceSettings): String {
    val names = s.enabledNames.ifEmpty { listOf("сервисы выключены") }.joinToString(", ")
    val rest = if (s.learnAuto) "сначала напрямую" else "через сервер"
    return "$names · прочие: $rest"
}

/** Строка «Сервисы» под сервером; нажатие открывает настройки сервисов. */
@Composable
fun ServicesRow(settings: ServiceSettings, onClick: () -> Unit, modifier: Modifier = Modifier) {
    val colors = MaterialTheme.colorScheme
    Surface(
        onClick = onClick,
        shape = MaterialTheme.shapes.extraLarge,
        color = colors.surfaceContainerHigh,
        modifier = modifier.fillMaxWidth(),
    ) {
        Row(
            Modifier.padding(start = 24.dp, end = 16.dp, top = 14.dp, bottom = 14.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text("Сервисы", style = MaterialTheme.typography.labelMedium, color = colors.onSurfaceVariant)
                Text(
                    servicesSummary(settings),
                    style = MaterialTheme.typography.titleMedium,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            Chevron(Modifier.size(24.dp), colors.onSurfaceVariant)
        }
    }
}

/**
 * Настройки сервисов: какие профили сервисов включены и куда в «Авто» идут прочие сайты.
 * Менять можно и при работающем VPN — ядро применяет настройки на ходу.
 */
@Composable
fun ServicesSheet(settings: ServiceSettings, onDismiss: () -> Unit) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    ModalBottomSheet(onDismissRequest = onDismiss, sheetState = sheetState) {
        Column(Modifier.padding(bottom = 24.dp)) {
            Text(
                "Сервисы",
                style = MaterialTheme.typography.titleLarge,
                modifier = Modifier.padding(start = 24.dp, end = 24.dp, bottom = 8.dp),
            )
            SwitchItem(
                title = "YouTube",
                description = "Приложения YouTube и сайты YouTube в браузере: обход, при неудаче — сервер в «Авто».",
                checked = settings.youtube,
                onCheckedChange = VpnController::setYouTube,
            )
            SwitchItem(
                title = "Instagram",
                description = "Приложение Instagram и сайт Instagram в браузере: обход, при неудаче — сервер в «Авто».",
                checked = settings.instagram,
                onCheckedChange = VpnController::setInstagram,
            )
            SwitchItem(
                title = "Прочие сайты в «Авто»: сначала напрямую",
                description = "Браузер и другие приложения сначала пробуют прямой путь с самообучением обхода; " +
                    "иначе — через сервер, как в ТЗ. В режиме «Обход» самообучение включено всегда.",
                checked = settings.learnAuto,
                onCheckedChange = VpnController::setLearnAuto,
            )
        }
    }
}

@Composable
private fun SwitchItem(title: String, description: String, checked: Boolean, onCheckedChange: (Boolean) -> Unit) {
    Row(
        Modifier
            .fillMaxWidth()
            .toggleable(value = checked, role = Role.Switch, onValueChange = onCheckedChange)
            .padding(start = 24.dp, end = 16.dp, top = 10.dp, bottom = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(title, style = MaterialTheme.typography.titleMedium)
            Text(
                description,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        Switch(checked = checked, onCheckedChange = null, modifier = Modifier.padding(start = 16.dp))
    }
}
