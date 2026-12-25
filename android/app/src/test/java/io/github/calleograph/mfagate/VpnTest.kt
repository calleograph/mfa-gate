package io.github.calleograph.mfagate

import io.github.calleograph.mfagate.vpn.Challenge
import io.github.calleograph.mfagate.vpn.VpnProfile
import org.junit.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class VpnTest {
    @Test fun challengeMethods() {
        val c = Challenge.parse("CRV1:R,E:abc.push,totp:dXNlcg==:Введите код: сейчас")!!
        assertEquals(listOf("push", "totp"), c.methods)
        assertEquals("CRV1:R,E:abc.push,totp:dXNlcg==:Введите код: сейчас", c.cookie)
        assertEquals(listOf("totp"), Challenge.parse("CRV1:R,E:abc:dXNlcg==:Код")!!.methods)   // сервер без списка способов
        assertNull(Challenge.parse("Неверный логин или пароль"))
    }

    @Test fun profile() {
        val text = "# Профиль VPN «Компания»: …\nclient\nremote vpn.example.org 1194\n<ca>\nx\n</ca>\n<tls-crypt>\ny\n</tls-crypt>\n"
        val p = VpnProfile.parse(text)!!
        assertEquals("Компания" to "vpn.example.org", p.name to p.host)
        assertNull(VpnProfile.parse("просто текст"))
        assertNull(VpnProfile.parse(text + "x".repeat(VpnProfile.MAX)))
    }
}
