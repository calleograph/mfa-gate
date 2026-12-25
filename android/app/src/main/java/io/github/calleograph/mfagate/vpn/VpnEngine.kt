package io.github.calleograph.mfagate.vpn

import androidx.annotation.Keep

/** Ядро OpenVPN 3 (src/main/cpp/engine.cpp). Методы ниже native-кода ядро вызывает само из потока [run]. */
@Keep
abstract class VpnEngine {
    /** Подключение целиком: возвращается после отключения, непустая строка — ошибка. [cookie] и [answer] — ответ на запрос второго фактора. */
    external fun run(profile: String, version: String, login: String, password: String, cookie: String, answer: String): String
    external fun stop()
    external fun reconnect()
    /** Получено и отправлено, байт. */
    external fun traffic(): LongArray

    abstract fun onEvent(name: String, info: String, error: Boolean, fatal: Boolean)
    abstract fun onLog(text: String)
    abstract fun protectSocket(fd: Int): Boolean
    abstract fun tunNew()
    abstract fun tunAddress(address: String, prefix: Int)
    abstract fun tunRoute(address: String, prefix: Int)
    abstract fun tunDns(address: String)
    abstract fun tunDomain(domain: String)
    abstract fun tunMtu(mtu: Int)
    abstract fun tunEstablish(): Int

    companion object { init { System.loadLibrary("mfagate_vpn") } }
}
