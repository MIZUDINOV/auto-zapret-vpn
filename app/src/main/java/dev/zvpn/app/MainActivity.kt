package dev.zvpn.app

import android.Manifest
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.lifecycle.lifecycleScope
import dev.zvpn.app.ui.MainScreen
import dev.zvpn.app.ui.ZvpnTheme
import dev.zvpn.core.Journal
import dev.zvpn.vpn.VpnController
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainActivity : ComponentActivity() {

    private val vpnConsent = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        if (result.resultCode == RESULT_OK) {
            VpnController.start(this)
        } else {
            Journal.w("пользователь не дал согласие на VPN")
            VpnController.reportError("Нет согласия на VPN")
        }
    }

    private val notificationsPermission = registerForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { /* уведомление о работе VPN желательно, но не обязательно */ }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        VpnController.init(this)
        enableEdgeToEdge()
        if (Build.VERSION.SDK_INT >= 33) {
            notificationsPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
        setContent {
            ZvpnTheme {
                MainScreen(
                    onConnect = ::connect,
                    onDisconnect = { VpnController.stop(this) },
                    onShareJournal = ::shareJournal,
                )
            }
        }
    }

    private fun shareJournal() {
        lifecycleScope.launch {
            val chooser = withContext(Dispatchers.IO) { runCatching { JournalExport.prepare(this@MainActivity) } }
            chooser.onSuccess { startActivity(it) }
                .onFailure { Journal.e("выгрузка журнала не удалась: ${it.message}") }
        }
    }

    private fun connect() {
        val consent = VpnController.prepare(this)
        if (consent != null) vpnConsent.launch(consent) else VpnController.start(this)
    }
}
