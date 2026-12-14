package dev.zvpn.uitest

import android.app.UiAutomation
import android.os.ParcelFileDescriptor

/**
 * Команды оболочки от имени shell (как adb shell).
 *
 * UiAutomation.executeShellCommand режет строку по пробелам и не знает кавычек,
 * поэтому сценарий подаём в sh через stdin: так работают кавычки, перенаправления и
 * JSON правок. stderr не читаем — при нужде дописывать в команду 2>&1.
 */
internal class Shell(private val ui: UiAutomation) {

    fun run(script: String): String {
        val fds = ui.executeShellCommandRw("sh")
        // [0] — stdout оболочки (читаем), [1] — её stdin (пишем).
        ParcelFileDescriptor.AutoCloseOutputStream(fds[1]).use {
            it.write("$script\nexit\n".toByteArray(Charsets.UTF_8))
        }
        return ParcelFileDescriptor.AutoCloseInputStream(fds[0]).use {
            String(it.readBytes(), Charsets.UTF_8)
        }
    }

    /** Отладочная команда ZVPN (приёмник требует DUMP — он есть только у shell). */
    fun zvpn(extras: String) {
        run("am broadcast -a dev.zvpn.DEBUG -n dev.zvpn/.app.DebugReceiver $extras >/dev/null 2>&1")
    }

    fun mark(text: String) = zvpn("--es mark ${q(text)}")
    fun stats() = zvpn("--ez stats true")
    fun forgetNodes() = zvpn("--ez forgetNodes true")
    fun overrides(json: String) = zvpn("--es overrides ${q(json)}")

    /** Текущая сеть: SSID Wi-Fi, иначе IPv4 на wlan0, иначе «mobile». */
    fun network(): String {
        val wifi = run("cmd wifi status 2>/dev/null")
        Regex("Wifi is connected to \"([^\"]*)\"").find(wifi)?.let { return it.groupValues[1] }
        val ip = run("ip -4 addr show wlan0 2>/dev/null")
        Regex("inet ([0-9.]+)").find(ip)?.let { return it.groupValues[1] }
        return "mobile"
    }

    companion object {
        /** Строка в одинарных кавычках для sh. */
        fun q(s: String) = "'" + s.replace("'", "'\\''") + "'"
    }
}
