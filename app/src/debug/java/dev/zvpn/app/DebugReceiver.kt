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
 *   adb shell am broadcast -a dev.zvpn.DEBUG -n dev.zvpn/.app.DebugReceiver --ez forget true
 *   adb shell am broadcast -a dev.zvpn.DEBUG -n dev.zvpn/.app.DebugReceiver --ez forgetNodes true
 *   adb shell am broadcast -a dev.zvpn.DEBUG -n dev.zvpn/.app.DebugReceiver --ez health true
 *
 * mark — строка в журнале (отметка серии замеров); overrides — правки настроек ядра
 * (только в памяти, до перезапуска приложения); stats — счётчики ядра одной строкой
 * журнала «статистика: {json}» (для разницы до/после замера); forget — забыть
 * подобранные стратегии и здоровье узлов; forgetNodes — забыть только здоровье узлов
 * (карантины, хронические уровни, nodehealth.json; перед блоком A/B-замера);
 * health — здоровье узлов текущей сети в журнал, по строке «здоровье узлов: …» на
 * сводку и на каждый узел.
 */
class DebugReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        VpnController.init(context)
        intent.getStringExtra("mark")?.let { Journal.i("отметка: $it") }
        if (intent.getBooleanExtra("stats", false)) Journal.i("статистика: ${NativeCore.statsJson()}")
        if (intent.getBooleanExtra("forget", false)) NativeCore.forgetStrategies()
        if (intent.getBooleanExtra("forgetNodes", false)) NativeCore.forgetNodes()
        if (intent.getBooleanExtra("health", false)) {
            // Журнал построчный: многострочный ответ ядра — отдельными записями.
            NativeCore.health().lineSequence().filter { it.isNotBlank() }
                .forEach { Journal.i("здоровье узлов: $it") }
        }
        intent.getStringExtra("overrides")?.let { json ->
            // Через контроллер: в очереди ядра (не в главном потоке) и с выбранным
            // пользователем режимом; правки живут до перезапуска приложения.
            val err = VpnController.debugConfigure(json)
            Journal.i(if (err == null) "отладка: правки настроек переданы ядру" else "отладка: правки не разобраны: $err")
        }
    }
}
