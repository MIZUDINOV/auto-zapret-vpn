package dev.zvpn.app.ui

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob

/**
 * Фоновые действия UI, которые должны завершиться, даже если экран или лист
 * закрыли сразу после нажатия (запись списка серверов и т. п.).
 */
internal val AppIo = CoroutineScope(SupervisorJob() + Dispatchers.IO)
