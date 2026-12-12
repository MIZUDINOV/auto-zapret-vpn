package dev.zvpn.app

import android.Manifest
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import dev.zvpn.app.ui.MainScreen
import dev.zvpn.app.ui.ZvpnTheme
import dev.zvpn.vpn.VpnController

class MainActivity : ComponentActivity() {

    private val vpnConsent = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        if (result.resultCode == RESULT_OK) {
            VpnController.start(this)
        } else {
            VpnController.reportError("Нет согласия на VPN")
        }
    }

    private val notificationsPermission = registerForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { /* уведомление о работе VPN желательно, но не обязательно */ }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        if (Build.VERSION.SDK_INT >= 33) {
            notificationsPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
        setContent {
            ZvpnTheme {
                MainScreen(
                    onConnect = ::connect,
                    onDisconnect = { VpnController.stop(this) },
                )
            }
        }
    }

    private fun connect() {
        val consent = VpnController.prepare(this)
        if (consent != null) vpnConsent.launch(consent) else VpnController.start(this)
    }
}
