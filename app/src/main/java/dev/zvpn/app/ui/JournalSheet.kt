package dev.zvpn.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.zvpn.core.JournalEntry
import dev.zvpn.core.LogLevel
import dev.zvpn.core.NativeCore
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext

private const val MAX_SHOWN = 1500

/** Журнал диагностики (ТЗ: «просмотр и выгрузка диагностического журнала»). */
@Composable
fun JournalSheet(onShare: () -> Unit, onDismiss: () -> Unit) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val entries = remember { mutableStateListOf<JournalEntry>() }
    val listState = rememberLazyListState()
    val timeFmt = remember { SimpleDateFormat("HH:mm:ss.SSS", Locale.ROOT) }

    // Новые записи подгружаем раз в секунду, пока журнал открыт.
    LaunchedEffect(Unit) {
        var last = 0L
        while (true) {
            val fresh = withContext(Dispatchers.IO) { NativeCore.journal(last, MAX_SHOWN) }
            if (fresh.isNotEmpty()) {
                val atBottom = !listState.canScrollForward
                last = fresh.last().seq
                entries.addAll(fresh)
                if (entries.size > MAX_SHOWN) entries.removeRange(0, entries.size - MAX_SHOWN)
                if (atBottom || entries.size == fresh.size) listState.scrollToItem(entries.lastIndex)
            }
            delay(1000)
        }
    }

    ModalBottomSheet(onDismissRequest = onDismiss, sheetState = sheetState) {
        Column(Modifier.fillMaxHeight(0.92f)) {
            Row(
                Modifier
                    .fillMaxWidth()
                    .padding(start = 24.dp, end = 16.dp, bottom = 8.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Column(Modifier.weight(1f).padding(end = 12.dp)) {
                    Text("Журнал", style = MaterialTheme.typography.titleLarge)
                    Text(
                        "Без содержимого трафика, паролей и ключей",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Button(onClick = onShare) { Text("Выгрузить") }
            }
            LazyColumn(
                state = listState,
                modifier = Modifier
                    .fillMaxWidth()
                    .weight(1f)
                    .padding(horizontal = 12.dp),
            ) {
                items(entries, key = { it.seq }) { e ->
                    val color = when (e.level) {
                        LogLevel.ERROR -> MaterialTheme.colorScheme.error
                        LogLevel.WARN -> MaterialTheme.colorScheme.tertiary
                        LogLevel.DEBUG -> MaterialTheme.colorScheme.onSurfaceVariant
                        LogLevel.INFO -> if (e.src == "app") MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurface
                    }
                    Text(
                        "${timeFmt.format(Date(e.timeMillis))} ${e.msg}",
                        color = color,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.sp,
                        lineHeight = 14.sp,
                        modifier = Modifier.padding(vertical = 2.dp),
                    )
                }
            }
        }
    }
}
