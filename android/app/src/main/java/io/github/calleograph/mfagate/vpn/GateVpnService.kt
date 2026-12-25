package io.github.calleograph.mfagate.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.VpnService
import android.os.Build
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import io.github.calleograph.mfagate.BuildConfig
import io.github.calleograph.mfagate.MainActivity
import io.github.calleograph.mfagate.R
import kotlin.concurrent.thread

/** VPN в отдельном потоке ядра OpenVPN 3; уведомление с кнопкой «Отключиться», пока соединение живо. */
class GateVpnService : VpnService() {
    private var engine: Engine? = null
    private var network: ConnectivityManager.NetworkCallback? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == STOP) { engine?.stop() ?: stopSelf(); return START_NOT_STICKY }
        val profile = Vpn.profile(this)
        // запуск системой («Постоянная VPN») без пароля невозможен: второй фактор обязателен при каждом входе
        if (profile == null || Vpn.password.isEmpty() || engine != null) {
            if (engine == null) {
                foreground(getString(R.string.vpn_need_login))
                ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
                stopSelf()
            }
            return START_NOT_STICKY
        }
        foreground(getString(R.string.vpn_connecting))
        val e = Engine().also { engine = it }
        val (password, cookie, answer) = Triple(Vpn.password, Vpn.cookie, Vpn.answer)
        thread(name = "vpn") {
            val error = e.run(profile.config, "MFA_Gate_Android_${BuildConfig.VERSION_NAME}", Vpn.login, password, cookie, answer)
            mainExecutor.execute { finished(e, error) }
        }
        return START_NOT_STICKY
    }

    private fun finished(e: Engine, error: String) {
        engine = null
        unwatch()
        val need = e.challenge
        Vpn.state.value = when {
            need != null -> VpnState.NeedFactor(need)
            e.failure != null -> VpnState.Off(e.failure)
            error.isNotBlank() && !e.connected -> VpnState.Off(getString(R.string.vpn_failed, error))
            else -> VpnState.Off()
        }
        if (need == null) Vpn.forget()
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    /** Система или пользователь отключили VPN в настройках. */
    override fun onRevoke() { engine?.stop() }

    override fun onDestroy() { engine?.stop(); unwatch(); super.onDestroy() }

    private fun foreground(text: String) {
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel(CHANNEL, getString(R.string.channel_vpn), NotificationManager.IMPORTANCE_LOW))
        val type = if (Build.VERSION.SDK_INT >= 34) ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED else 0
        ServiceCompat.startForeground(this, NOTIFICATION, notification(text), type)
    }

    private fun notification(text: String): Notification {
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        val stop = PendingIntent.getService(this, 1, Intent(this, GateVpnService::class.java).setAction(STOP), PendingIntent.FLAG_IMMUTABLE)
        return NotificationCompat.Builder(this, CHANNEL).setSmallIcon(R.drawable.ic_notification).setContentTitle(getString(R.string.vpn_title))
            .setContentText(text).setContentIntent(open).setOngoing(true).setOnlyAlertOnce(true).addAction(0, getString(R.string.vpn_disconnect), stop).build()
    }

    /** Wi-Fi сменился на мобильную сеть или обратно — переподключаемся сразу. */
    private fun watch() {
        if (network != null) return
        var first = true
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(n: Network) { if (first) first = false else engine?.reconnect() }
        }
        getSystemService(ConnectivityManager::class.java).registerDefaultNetworkCallback(cb)
        network = cb
    }

    private fun unwatch() {
        network?.let { getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(it) }
        network = null
    }

    private inner class Engine : VpnEngine() {
        @Volatile var challenge: Challenge? = null
        @Volatile var failure: String? = null
        @Volatile var connected = false
        private var tun = Builder()
        private var address = ""
        private var full = false   // весь трафик через VPN

        override fun onEvent(name: String, info: String, error: Boolean, fatal: Boolean) {
            if (BuildConfig.DEBUG) Log.d("vpn", "$name error=$error fatal=$fatal")
            when (name) {
                "DYNAMIC_CHALLENGE" -> challenge = Challenge.parse(info)
                "AUTH_PENDING" -> Vpn.state.value = VpnState.Connecting(Vpn.asking(this@GateVpnService), waiting = true)
                "ASSIGN_IP" -> Vpn.state.value = VpnState.Connecting(getString(R.string.vpn_network))
                "RECONNECTING" -> if (connected) Vpn.state.value = VpnState.Connecting(getString(R.string.vpn_reconnecting))
                "CONNECTED" -> {
                    val since = (Vpn.state.value as? VpnState.On)?.since ?: System.currentTimeMillis()
                    connected = true
                    Vpn.forget()   // дальше ядро переподключается по токену сервера
                    Vpn.state.value = VpnState.On(address, since)
                    getSystemService(NotificationManager::class.java).notify(NOTIFICATION, notification(getString(R.string.vpn_connected)))
                    mainExecutor.execute(::watch)
                }
                "AUTH_FAILED" -> failure = info.ifBlank { getString(R.string.vpn_bad_password) }
                else -> if (fatal && error) failure = failure ?: explain(name, info)
            }
        }

        /** Частые ошибки ядра — словами; остальные показываем как есть, чтобы их можно было назвать администратору. */
        private fun explain(name: String, info: String) = when {
            name == "CLIENT_HALT" -> getString(R.string.vpn_closed)
            name == "CONNECTION_TIMEOUT" -> getString(R.string.vpn_no_answer)
            else -> getString(R.string.vpn_failed, info.ifBlank { name })
        }

        override fun onLog(text: String) { if (BuildConfig.DEBUG) Log.d("vpn", text) }
        override fun protectSocket(fd: Int) = protect(fd)

        override fun tunNew() { tun = Builder().setSession(getString(R.string.app_name)); full = false }
        override fun tunAddress(address: String, prefix: Int) { if (':' !in address) this.address = address; tun.addAddress(address, prefix) }
        override fun tunRoute(address: String, prefix: Int) { if (prefix == 0) full = true; tun.addRoute(address, prefix) }
        override fun tunDns(address: String) { tun.addDnsServer(address) }
        override fun tunDomain(domain: String) { tun.addSearchDomain(domain) }
        override fun tunMtu(mtu: Int) { tun.setMtu(mtu) }
        override fun tunEstablish(): Int {
            // в туннеле только IPv4. Когда через VPN идут лишь сети компании, IPv6 остаётся у обычной сети; когда весь трафик — система его закрывает
            if (!full) tun.allowFamily(android.system.OsConstants.AF_INET6)
            if (Build.VERSION.SDK_INT >= 29) tun.setMetered(false)
            return tun.establish()?.detachFd() ?: -1   // дескриптор закроет ядро
        }
    }

    companion object {
        const val STOP = "io.github.calleograph.mfagate.VPN_STOP"
        private const val CHANNEL = "vpn"
        private const val NOTIFICATION = 7001
    }
}
