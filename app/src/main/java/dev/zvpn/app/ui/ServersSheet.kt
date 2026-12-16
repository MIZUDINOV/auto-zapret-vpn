package dev.zvpn.app.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.FilledTonalIconButton
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import dev.zvpn.vpn.VpnController
import dev.zvpn.vpn.WgConnKind
import dev.zvpn.vpn.WgConnection
import dev.zvpn.vpn.WgServer
import dev.zvpn.vpn.WgState
import dev.zvpn.vpn.WgStore
import kotlinx.coroutines.launch

private const val DROP_HINT = "Сейчас режим работает через сервер. Сначала смените режим на «Обход» или отключите VPN."

/**
 * Состояние сервера: цветная точка и подпись («Подключён», «Подключается…» и т. п.),
 * как в приложениях WireGuard/AmneziaWG.
 */
@Composable
fun WgConnectionLine(conn: WgConnection, modifier: Modifier = Modifier) {
    val colors = MaterialTheme.colorScheme
    val dot = when (conn.kind) {
        WgConnKind.CONNECTED -> CONNECTED_GREEN
        WgConnKind.CONNECTING -> colors.tertiary
        WgConnKind.NO_RESPONSE, WgConnKind.ERROR -> colors.error
        WgConnKind.IDLE -> colors.outline
    }
    Row(modifier, verticalAlignment = Alignment.CenterVertically) {
        Box(
            Modifier
                .size(8.dp)
                .clip(CircleShape)
                .background(dot),
        )
        Spacer(Modifier.width(8.dp))
        Text(
            conn.text,
            style = MaterialTheme.typography.bodySmall,
            color = if (conn.kind == WgConnKind.NO_RESPONSE || conn.kind == WgConnKind.ERROR) colors.error else colors.onSurfaceVariant,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

private val CONNECTED_GREEN = Color(0xFF3DDC84)

/** Строка «Сервер WireGuard» под выбором режима; нажатие открывает список серверов. */
@Composable
fun ServerRow(server: WgServer?, conn: WgConnection, onClick: () -> Unit, modifier: Modifier = Modifier) {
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
                Text("Сервер WireGuard", style = MaterialTheme.typography.labelMedium, color = colors.onSurfaceVariant)
                if (server != null) {
                    Text(server.name, style = MaterialTheme.typography.titleMedium, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    Text(
                        server.subtitle,
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    WgConnectionLine(conn, Modifier.padding(top = 2.dp))
                } else {
                    Text("Не выбран", style = MaterialTheme.typography.titleMedium)
                    Text("Нажмите, чтобы добавить", style = MaterialTheme.typography.bodySmall, color = colors.onSurfaceVariant)
                }
            }
            Chevron(Modifier.size(24.dp), colors.onSurfaceVariant)
        }
    }
}

/**
 * Список серверов WireGuard: переключатель выбирает активный (только один),
 * меню строки — переименовать и удалить, «+» — добавить.
 */
@Composable
fun ServersSheet(state: WgState, activeConn: WgConnection, onAdd: () -> Unit, onDismiss: () -> Unit) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    var hint by remember { mutableStateOf<String?>(null) }
    var renaming by remember { mutableStateOf<WgServer?>(null) }
    var deleting by remember { mutableStateOf<WgServer?>(null) }

    // Не в scope листа: если лист закроют сразу после нажатия, действие не потеряется.
    fun io(block: () -> Unit) = AppIo.launch { block() }

    ModalBottomSheet(onDismissRequest = onDismiss, sheetState = sheetState) {
        Column(Modifier.padding(bottom = 24.dp)) {
            Row(
                Modifier
                    .fillMaxWidth()
                    .padding(start = 24.dp, end = 16.dp, bottom = 8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text("Серверы WireGuard", style = MaterialTheme.typography.titleLarge, modifier = Modifier.weight(1f))
                FilledTonalIconButton(onClick = onAdd) {
                    PlusGlyph(Modifier.size(24.dp), MaterialTheme.colorScheme.onSecondaryContainer)
                }
            }
            if (state.servers.isEmpty()) {
                EmptyServers(onAdd)
            } else {
                Text(
                    "Через активный сервер идёт трафик в режимах «WireGuard» и «Авто».",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(horizontal = 24.dp),
                )
                Spacer(Modifier.height(8.dp))
                LazyColumn(Modifier.heightIn(max = 480.dp)) {
                    items(state.servers, key = { it.id }) { server ->
                        ServerItem(
                            server = server,
                            active = server.id == state.activeId,
                            conn = activeConn.takeIf { server.id == state.activeId },
                            onActiveChange = { on ->
                                hint = null
                                when {
                                    on -> io { VpnController.setActiveServer(server.id) }
                                    VpnController.canDropServer() -> io { VpnController.setActiveServer(null) }
                                    else -> hint = DROP_HINT
                                }
                            },
                            onRename = { renaming = server },
                            onDelete = {
                                hint = null
                                if (server.id == state.activeId && !VpnController.canDropServer()) hint = DROP_HINT else deleting = server
                            },
                        )
                    }
                }
            }
            hint?.let {
                Text(
                    it,
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.error,
                    modifier = Modifier.padding(horizontal = 24.dp, vertical = 8.dp),
                )
            }
        }
    }

    renaming?.let { server ->
        RenameDialog(
            current = server.name,
            onConfirm = { name ->
                renaming = null
                io { VpnController.renameServer(server.id, name) }
            },
            onDismiss = { renaming = null },
        )
    }
    deleting?.let { server ->
        AlertDialog(
            onDismissRequest = { deleting = null },
            title = { Text("Удалить сервер?") },
            text = {
                Text(
                    "«${server.name}» (${server.endpoint}) будет удалён с телефона вместе с ключами. " +
                        "Вернуть его можно только повторным импортом конфига.",
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    deleting = null
                    io { VpnController.deleteServer(server.id) }
                }) { Text("Удалить", color = MaterialTheme.colorScheme.error) }
            },
            dismissButton = { TextButton(onClick = { deleting = null }) { Text("Отмена") } },
        )
    }
}

@Composable
private fun EmptyServers(onAdd: () -> Unit) {
    Column(
        Modifier
            .fillMaxWidth()
            .padding(horizontal = 24.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text(
            "Серверов пока нет. Добавьте конфиг WireGuard из файла .conf, QR-кода или текстом — " +
                "он нужен для режимов «WireGuard» и «Авто».",
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Button(onClick = onAdd, modifier = Modifier.fillMaxWidth()) { Text("Добавить сервер") }
    }
}

@Composable
private fun ServerItem(
    server: WgServer,
    active: Boolean,
    conn: WgConnection?,
    onActiveChange: (Boolean) -> Unit,
    onRename: () -> Unit,
    onDelete: () -> Unit,
) {
    var menu by remember { mutableStateOf(false) }
    Row(
        Modifier
            .fillMaxWidth()
            .toggleable(value = active, role = Role.Switch, onValueChange = onActiveChange)
            .padding(start = 24.dp, end = 8.dp, top = 10.dp, bottom = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(server.name, style = MaterialTheme.typography.titleMedium, maxLines = 1, overflow = TextOverflow.Ellipsis)
            Text(
                server.subtitle,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            conn?.let { WgConnectionLine(it, Modifier.padding(top = 2.dp)) }
        }
        Switch(checked = active, onCheckedChange = null, modifier = Modifier.padding(horizontal = 8.dp))
        Box {
            IconButton(onClick = { menu = true }) {
                MoreGlyph(Modifier.size(24.dp), MaterialTheme.colorScheme.onSurfaceVariant)
            }
            DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
                DropdownMenuItem(text = { Text("Переименовать") }, onClick = { menu = false; onRename() })
                DropdownMenuItem(
                    text = { Text("Удалить", color = MaterialTheme.colorScheme.error) },
                    onClick = { menu = false; onDelete() },
                )
            }
        }
    }
}

@Composable
private fun RenameDialog(current: String, onConfirm: (String) -> Unit, onDismiss: () -> Unit) {
    var name by remember { mutableStateOf(current) }
    val valid = name.isNotBlank()
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Название сервера") },
        text = {
            OutlinedTextField(
                value = name,
                onValueChange = { name = it.take(WgStore.MAX_NAME) },
                singleLine = true,
                isError = !valid,
                supportingText = { if (!valid) Text("Введите название") },
                keyboardOptions = KeyboardOptions(imeAction = ImeAction.Done),
            )
        },
        confirmButton = { TextButton(onClick = { onConfirm(name) }, enabled = valid) { Text("Сохранить") } },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Отмена") } },
    )
}
