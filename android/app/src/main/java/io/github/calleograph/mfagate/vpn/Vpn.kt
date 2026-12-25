package io.github.calleograph.mfagate.vpn

import android.content.Context
import android.content.Intent
import androidx.core.content.ContextCompat
import io.github.calleograph.mfagate.R
import kotlinx.coroutines.flow.MutableStateFlow

/** Запрос второго фактора от сервера: `CRV1:R,E:<транзакция>.<способы>:<логин base64>:<текст>`. */
data class Challenge(val cookie: String, val methods: List<String>) {
    companion object {
        fun parse(cookie: String): Challenge? {
            val p = cookie.split(":", limit = 5)
            if (p.size != 5 || p[0] != "CRV1") return null
            // сервер без списка способов ждёт код
            return Challenge(cookie, p[2].substringAfter('.', "totp").split(','))
        }
    }
}

sealed interface VpnState {
    data class Off(val error: String? = null) : VpnState
    /** [waiting] — человек подтверждает вход на телефоне или в мессенджере. */
    data class Connecting(val text: String, val waiting: Boolean = false) : VpnState
    data class NeedFactor(val challenge: Challenge) : VpnState
    data class On(val address: String, val since: Long) : VpnState
}

data class VpnProfile(val name: String, val host: String, val config: String) {
    companion object {
        /** null — не профиль MFA Gate. */
        fun parse(text: String): VpnProfile? {
            val host = Regex("^remote\\s+(\\S+)", RegexOption.MULTILINE).find(text)?.groupValues?.get(1)
            if (text.length > MAX || host == null || "<tls-crypt>" !in text || "<ca>" !in text) return null
            return VpnProfile(Regex("Профиль VPN «([^»]{1,64})»").find(text)?.groupValues?.get(1) ?: host, host, text)
        }
        const val MAX = 65536
    }
}

/** Состояние VPN и команды службе; общее для экрана и [GateVpnService]. Пароль живёт только в памяти до ответа на второй фактор. */
object Vpn {
    val state = MutableStateFlow<VpnState>(VpnState.Off())
    internal var login = ""
    internal var password = ""
    internal var answer = ""
    internal var cookie = ""

    private fun prefs(ctx: Context) = ctx.getSharedPreferences("vpn", Context.MODE_PRIVATE)
    fun profile(ctx: Context) = prefs(ctx).getString("profile", null)?.let(VpnProfile::parse)
    fun lastLogin(ctx: Context) = prefs(ctx).getString("login", "").orEmpty()
    fun save(ctx: Context, p: VpnProfile?) = prefs(ctx).edit().putString("profile", p?.config).apply()

    fun connect(ctx: Context, login: String, password: String) {
        prefs(ctx).edit().putString("login", login).apply()
        this.login = login; this.password = password; cookie = ""; answer = ""
        start(ctx, "Проверяем логин и пароль")
    }

    fun answer(ctx: Context, value: String) {
        val need = state.value as? VpnState.NeedFactor ?: return
        cookie = need.challenge.cookie; answer = value
        if (value.all(Char::isDigit)) start(ctx, "Проверяем код") else start(ctx, asking(ctx), waiting = true)
    }

    /** Что показать, пока человек подтверждает вход выбранным способом. */
    internal fun asking(ctx: Context) = ctx.getString(when (answer) { "telegram" -> R.string.vpn_check_telegram; "max" -> R.string.vpn_check_max; else -> R.string.vpn_check_phone })

    fun cancel(ctx: Context) {
        forget()
        if (state.value is VpnState.NeedFactor) state.value = VpnState.Off()
        else ctx.startService(Intent(ctx, GateVpnService::class.java).setAction(GateVpnService.STOP))
    }

    internal fun forget() { password = ""; cookie = ""; answer = "" }

    private fun start(ctx: Context, text: String, waiting: Boolean = false) {
        state.value = VpnState.Connecting(text, waiting)
        ContextCompat.startForegroundService(ctx, Intent(ctx, GateVpnService::class.java))
    }
}
