package dev.zvpn.app

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import dev.zvpn.core.Journal
import dev.zvpn.core.NativeCore
import dev.zvpn.vpn.VpnController

/**
 * Отладочные команды по adb (только debug-сборка):
 *
 *   adb shell am broadcast -a dev.zvpn.DEBUG -n dev.zvpn/.app.DebugReceiver --es mark "замер 1 start"
 *   adb shell am broadcast -a dev.zvpn.DEBUG -n dev.zvpn/.app.DebugReceiver --es overrides '{"services":{"youtube":{"quic":{"video":"allow"}}}}'
 *
 *   adb shell am broadcast -a dev.zvpn.DEBUG -n dev.zvpn/.app.DebugReceiver --ez stats true
 *
 * mark — строка в журнале (отметка серии замеров); overrides — правки настроек ядра
 * (только в памяти, до перезапуска приложения); stats — счётчики ядра одной строкой
 * журнала «статистика: {json}» (для разницы до/после замера).
 */
class DebugReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        VpnController.init(context)
        intent.getStringExtra("mark")?.let { Journal.i("отметка: $it") }
        if (intent.getBooleanExtra("stats", false)) Journal.i("статистика: ${NativeCore.statsJson()}")
        if (intent.getBooleanExtra("forget", false)) NativeCore.forgetStrategies()
        intent.getStringExtra("overrides")?.let { json ->
            val err = NativeCore.configure(json)
            Journal.i(if (err == null) "отладка: правки настроек применены" else "отладка: правки отклонены: $err")
        }
    }
}
