package dev.zvpn.app.ui

import android.content.ClipboardManager
import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.LoadingIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.OffsetMapping
import androidx.compose.ui.text.input.TransformedText
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.google.android.gms.common.moduleinstall.ModuleInstall
import com.google.mlkit.vision.barcode.common.Barcode
import com.google.mlkit.vision.codescanner.GmsBarcodeScannerOptions
import com.google.mlkit.vision.codescanner.GmsBarcodeScanning
import dev.zvpn.core.NativeCore
import dev.zvpn.core.WG_MAX_CONFIG_BYTES
import dev.zvpn.core.WgIssue
import dev.zvpn.core.WgParseResult
import dev.zvpn.vpn.VpnController
import dev.zvpn.vpn.WgInvalidConfigException
import dev.zvpn.vpn.WgStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Откуда взят конфиг: от этого зависят кнопки «попробовать снова». */
private enum class Source { FILE, QR, TEXT }

/** Шаг окна добавления. */
private sealed interface Step {
    data object Choose : Step
    data object Busy : Step
    /** Текст вводится вручную; [result] — итог последней проверки (ошибки под полем). */
    data class Paste(val result: WgParseResult? = null) : Step
    /** Файл или QR не прошли проверку (или не прочитались: [message]). */
    data class Invalid(val source: Source, val result: WgParseResult?, val message: String? = null) : Step
    data class Valid(val source: Source, val conf: ByteArray, val result: WgParseResult) : Step
}

/**
 * Модальное окно «Добавить сервер WireGuard»: файл .conf, QR-код или текст →
 * проверка ядром → ошибки по строкам или сводка и название → сохранение.
 */
@Composable
fun AddServerDialog(onDismiss: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var step by remember { mutableStateOf<Step>(Step.Choose) }
    var name by remember { mutableStateOf("") }
    var pasted by remember { mutableStateOf("") }
    var saveError by remember { mutableStateOf<String?>(null) }
    var saving by remember { mutableStateOf(false) }

    /** Проверка ядром; суффикс имени — для файла. */
    fun check(source: Source, conf: ByteArray, suggestedName: String) {
        step = Step.Busy
        scope.launch {
            val result = withContext(Dispatchers.Default) { NativeCore.parseWireGuard(conf) }
            step = when {
                result.ok -> {
                    name = suggestedName
                    Step.Valid(source, conf, result)
                }
                source == Source.TEXT -> Step.Paste(result)
                else -> Step.Invalid(source, result)
            }
        }
    }

    val pickFile = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult // отменили выбор
        step = Step.Busy
        scope.launch {
            val read = withContext(Dispatchers.IO) { runCatching { readConfig(context, uri) } }
            read.onSuccess { (bytes, fileName) -> check(Source.FILE, bytes, fileName) }
                .onFailure { step = Step.Invalid(Source.FILE, null, "Файл не прочитался: ${it.message ?: it.javaClass.simpleName}") }
        }
    }

    fun scanQr() {
        val options = GmsBarcodeScannerOptions.Builder()
            .setBarcodeFormats(Barcode.FORMAT_QR_CODE)
            .enableAutoZoom()
            .build()
        val scanner = GmsBarcodeScanning.getClient(context, options)
        step = Step.Busy
        // Сканер — модуль Google Play services; без них (или пока модуль не скачан) — понятная ошибка.
        ModuleInstall.getClient(context).areModulesAvailable(scanner)
            .addOnSuccessListener { availability ->
                if (!availability.areModulesAvailable()) {
                    ModuleInstall.getClient(context).deferredInstall(scanner)
                    step = Step.Invalid(Source.QR, null, QR_DOWNLOADING)
                    return@addOnSuccessListener
                }
                scanner.startScan()
                    .addOnSuccessListener { barcode ->
                        val bytes = barcode.rawValue?.toByteArray() ?: barcode.rawBytes ?: ByteArray(0)
                        check(Source.QR, bytes, "")
                    }
                    .addOnCanceledListener { step = Step.Choose }
                    .addOnFailureListener { step = Step.Invalid(Source.QR, null, "Сканер QR не запустился: ${it.message ?: it.javaClass.simpleName}") }
            }
            .addOnFailureListener { step = Step.Invalid(Source.QR, null, QR_UNAVAILABLE) }
    }

    fun retry(source: Source) = when (source) {
        Source.FILE -> pickFile.launch(arrayOf("*/*")) // у .conf нет надёжного MIME-типа
        Source.QR -> scanQr()
        Source.TEXT -> step = Step.Paste()
    }

    Dialog(onDismissRequest = onDismiss, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        Surface(
            shape = MaterialTheme.shapes.extraLarge,
            color = MaterialTheme.colorScheme.surfaceContainerHigh,
            modifier = Modifier
                .fillMaxWidth(0.92f)
                .heightIn(max = 720.dp),
        ) {
            Column(
                Modifier
                    .verticalScroll(rememberScrollState())
                    .padding(24.dp),
                verticalArrangement = Arrangement.spacedBy(16.dp),
            ) {
                Text("Добавить сервер WireGuard", style = MaterialTheme.typography.headlineSmall)
                when (val s = step) {
                    Step.Choose -> ChooseSource(
                        onFile = { retry(Source.FILE) },
                        onQr = { retry(Source.QR) },
                        onText = { retry(Source.TEXT) },
                        onCancel = onDismiss,
                    )
                    Step.Busy -> Row(
                        Modifier.fillMaxWidth().padding(vertical = 24.dp),
                        horizontalArrangement = Arrangement.Center,
                    ) { LoadingIndicator(Modifier.size(48.dp)) }
                    is Step.Paste -> PasteConfig(
                        text = pasted,
                        onTextChange = { pasted = it },
                        result = s.result,
                        onPaste = { clipboardText(context)?.let { pasted = it } },
                        onCheck = { check(Source.TEXT, pasted.toByteArray(), "") },
                        onBack = { step = Step.Choose },
                    )
                    is Step.Invalid -> InvalidConfig(
                        source = s.source,
                        result = s.result,
                        message = s.message,
                        onRetry = { retry(s.source) },
                        onBack = { step = Step.Choose },
                    )
                    is Step.Valid -> ValidConfig(
                        result = s.result,
                        name = name,
                        onNameChange = { name = it.take(WgStore.MAX_NAME) },
                        error = saveError,
                        saving = saving,
                        onSave = {
                            if (saving) return@ValidConfig // повторное нажатие не добавит сервер дважды
                            saving = true
                            saveError = null
                            scope.launch {
                                // NonCancellable: окно могут закрыть, а сервер всё равно сохранится целиком.
                                val saved = withContext(Dispatchers.IO + NonCancellable) {
                                    runCatching { VpnController.addServer(name, s.conf) }
                                }
                                saving = false
                                saved.onSuccess { onDismiss() }.onFailure {
                                    if (it is WgInvalidConfigException) step = Step.Invalid(s.source, it.result)
                                    else saveError = "Не сохранилось: ${it.message ?: it.javaClass.simpleName}"
                                }
                            }
                        },
                        onBack = { step = if (s.source == Source.TEXT) Step.Paste() else Step.Choose },
                    )
                }
            }
        }
    }
}

private const val QR_UNAVAILABLE =
    "Сканер QR недоступен: на телефоне нет сервисов Google Play. Импортируйте файл .conf или вставьте текст конфига."
private const val QR_DOWNLOADING =
    "Сканер QR ещё загружается сервисами Google Play. Попробуйте через минуту или импортируйте файл."

@Composable
private fun ChooseSource(onFile: () -> Unit, onQr: () -> Unit, onText: () -> Unit, onCancel: () -> Unit) {
    Text(
        "Конфиг WireGuard или AmneziaWG выдаёт ваш VPN-провайдер или панель сервера (wg-easy, 3x-ui, Amnezia и т. п.).",
        style = MaterialTheme.typography.bodyMedium,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
    )
    SourceButton("Из файла", "Файл .conf из загрузок, мессенджера или облака", onFile)
    SourceButton("Сканировать QR-код", "QR-код с экрана компьютера или из панели сервера", onQr)
    SourceButton("Вставить текст", "Скопированный текст конфига", onText)
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
        TextButton(onClick = onCancel) { Text("Отмена") }
    }
}

@Composable
private fun SourceButton(title: String, subtitle: String, onClick: () -> Unit) {
    Surface(
        onClick = onClick,
        shape = MaterialTheme.shapes.large,
        color = MaterialTheme.colorScheme.secondaryContainer,
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(Modifier.padding(horizontal = 20.dp, vertical = 14.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(title, style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.onSecondaryContainer)
            Text(subtitle, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSecondaryContainer)
        }
    }
}

@Composable
private fun PasteConfig(
    text: String,
    onTextChange: (String) -> Unit,
    result: WgParseResult?,
    onPaste: () -> Unit,
    onCheck: () -> Unit,
    onBack: () -> Unit,
) {
    val errorLines = result?.errors?.map { it.line }?.filter { it > 0 }?.toSet().orEmpty()
    val highlight = MaterialTheme.colorScheme.errorContainer
    OutlinedTextField(
        value = text,
        onValueChange = onTextChange,
        label = { Text("Текст конфига") },
        placeholder = { Text("[Interface]\nPrivateKey = …\nAddress = …\n\n[Peer]\n…") },
        textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace, fontSize = 12.sp),
        minLines = 8,
        maxLines = 16,
        isError = result?.errors?.isNotEmpty() == true,
        visualTransformation = remember(errorLines, highlight) { LineHighlight(errorLines, highlight) },
        // Password: клавиатура не запоминает введённое — в тексте закрытый ключ.
        keyboardOptions = KeyboardOptions(
            capitalization = KeyboardCapitalization.None,
            autoCorrectEnabled = false,
            keyboardType = KeyboardType.Password,
            imeAction = ImeAction.None,
        ),
        modifier = Modifier.fillMaxWidth(),
    )
    result?.let { IssuesCard(it) }
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
        OutlinedButton(onClick = onPaste) { Text("Вставить из буфера") }
        Row(Modifier.weight(1f), horizontalArrangement = Arrangement.End) {
            TextButton(onClick = onBack) { Text("Назад") }
            Button(onClick = onCheck, enabled = text.isNotBlank()) { Text("Проверить") }
        }
    }
}

@Composable
private fun InvalidConfig(source: Source, result: WgParseResult?, message: String?, onRetry: () -> Unit, onBack: () -> Unit) {
    message?.let { ErrorCard("Не получилось", listOf(it)) }
    result?.let { IssuesCard(it) }
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
        TextButton(onClick = onBack) { Text("Назад") }
        Button(onClick = onRetry) {
            Text(if (source == Source.QR) "Сканировать снова" else "Выбрать другой файл")
        }
    }
}

@Composable
private fun ValidConfig(
    result: WgParseResult,
    name: String,
    onNameChange: (String) -> Unit,
    error: String?,
    saving: Boolean,
    onSave: () -> Unit,
    onBack: () -> Unit,
) {
    val s = result.summary ?: return
    OutlinedTextField(
        value = name,
        onValueChange = onNameChange,
        label = { Text("Название") },
        placeholder = { Text("Например, Амстердам") },
        supportingText = { Text("Можно оставить пустым — будет «Сервер N»") },
        singleLine = true,
        keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.Sentences, imeAction = ImeAction.Done),
        modifier = Modifier.fillMaxWidth(),
    )
    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            SummaryLine("Сервер", s.endpoint + if (s.peers > 1) " (+${s.peers - 1})" else "")
            SummaryLine("Протокол", if (s.isAmnezia) "${s.protocol} — с маскировкой от блокировок" else s.protocol)
            SummaryLine("Адрес в туннеле", s.addresses.joinToString())
            SummaryLine("DNS", s.dns.joinToString().ifEmpty { "не указан — DNS текущей сети" })
            SummaryLine("Весь трафик через сервер", if (s.fullTunnel) "да" else "нет, только часть адресов")
        }
    }
    if (result.warnings.isNotEmpty()) {
        Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.tertiaryContainer)) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text("Обратите внимание", style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.onTertiaryContainer)
                result.warnings.forEach {
                    Text(issueText(it), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onTertiaryContainer)
                }
            }
        }
    }
    error?.let { ErrorCard("Ошибка", listOf(it)) }
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
        TextButton(onClick = onBack) { Text("Назад") }
        Button(onClick = onSave, enabled = !saving) { Text(if (saving) "Сохраняю…" else "Сохранить") }
    }
}

@Composable
private fun SummaryLine(label: String, value: String) {
    Column {
        Text(label, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Text(value, style = MaterialTheme.typography.bodyMedium)
    }
}

/** Ошибки проверки. Предупреждения при ошибках не показываем — сначала главное. */
@Composable
private fun IssuesCard(result: WgParseResult) {
    if (result.errors.isEmpty()) return
    ErrorCard("Конфиг не подходит", result.errors.sortedBy { it.line }.map(::issueText))
}

@Composable
private fun ErrorCard(title: String, lines: List<String>) {
    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer)) {
        Column(Modifier.padding(16.dp).fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(title, style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.onErrorContainer)
            lines.forEach { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onErrorContainer) }
        }
    }
}

private fun issueText(i: WgIssue) = if (i.line > 0) "Строка ${i.line}: ${i.message}" else i.message

/** Подсветка строк с ошибками в поле ввода (номера строк — с 1). */
private class LineHighlight(private val lines: Set<Int>, private val color: Color) : VisualTransformation {
    override fun filter(text: AnnotatedString): TransformedText {
        if (lines.isEmpty()) return TransformedText(text, OffsetMapping.Identity)
        val out = buildAnnotatedString {
            append(text)
            var start = 0
            text.text.split('\n').forEachIndexed { i, line ->
                if ((i + 1) in lines) addStyle(SpanStyle(background = color), start, start + line.length)
                start += line.length + 1
            }
        }
        return TransformedText(out, OffsetMapping.Identity)
    }

    override fun equals(other: Any?) = other is LineHighlight && other.lines == lines && other.color == color
    override fun hashCode() = lines.hashCode() * 31 + color.hashCode()
}

/**
 * Читает не больше WG_MAX_CONFIG_BYTES + 1 байт: файл крупнее ядро само отклонит
 * («больше 64 КБ»), а читать гигабайтное видео целиком незачем.
 * Имя по умолчанию — имя файла без «.conf».
 */
private fun readConfig(context: Context, uri: Uri): Pair<ByteArray, String> {
    val bytes = context.contentResolver.openInputStream(uri)?.use { input ->
        // readNBytes — только с API 33, а minSdk 29.
        val buf = ByteArray(WG_MAX_CONFIG_BYTES + 1)
        var n = 0
        while (n < buf.size) {
            val r = input.read(buf, n, buf.size - n)
            if (r < 0) break
            n += r
        }
        buf.copyOf(n)
    } ?: error("нет доступа к файлу")
    val fileName = context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
        if (c.moveToFirst()) c.getString(0) else null
    }.orEmpty()
    return bytes to fileName.removeSuffix(".conf").removeSuffix(".CONF")
}

private fun clipboardText(context: Context): String? =
    context.getSystemService(ClipboardManager::class.java)?.primaryClip
        ?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(context)?.toString()
