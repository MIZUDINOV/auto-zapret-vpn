package dev.zvpn.app

import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.core.content.FileProvider
import dev.zvpn.core.NativeCore
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

/**
 * Выгрузка журнала: файлы ядра склеиваются в один текстовый файл с шапкой
 * (устройство, Android, версии) и отдаются системному «Поделиться».
 */
object JournalExport {
    /** Готовит файл (на фоновом потоке) и возвращает Intent системного «Поделиться». */
    fun prepare(context: Context): Intent {
        val dir = File(context.cacheDir, "journal").apply { mkdirs() }
        dir.listFiles()?.forEach { it.delete() } // прошлые выгрузки
        val stamp = SimpleDateFormat("yyyyMMdd-HHmmss", Locale.ROOT).format(Date())
        val out = File(dir, "zvpn-journal-$stamp.txt")
        val app = runCatching { context.packageManager.getPackageInfo(context.packageName, 0).versionName }.getOrNull()
        out.bufferedWriter().use { w ->
            w.write("ZVPN — диагностический журнал\n")
            w.write("Выгружен: ${Date()}\n")
            w.write("Устройство: ${Build.MANUFACTURER} ${Build.MODEL}, Android ${Build.VERSION.RELEASE} (SDK ${Build.VERSION.SDK_INT})\n")
            w.write("Приложение: $app, ядро: ${NativeCore.version.substringBefore(" (")}\n")
            val tz = TimeZone.getDefault()
            w.write("Время в журнале: ${tz.id}, UTC%+.1f ч\n".format(tz.getOffset(System.currentTimeMillis()) / 3_600_000.0))
            w.write("В журнале нет содержимого трафика, паролей, ключей WireGuard и токенов.\n\n")
            for (f in NativeCore.journalFiles()) {
                f.bufferedReader().use { it.copyTo(w) }
            }
        }
        val uri = FileProvider.getUriForFile(context, "${context.packageName}.journal", out)
        val send = Intent(Intent.ACTION_SEND)
            .setType("text/plain")
            .putExtra(Intent.EXTRA_STREAM, uri)
            .putExtra(Intent.EXTRA_SUBJECT, out.name)
            .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        return Intent.createChooser(send, "Выгрузить журнал")
    }
}
