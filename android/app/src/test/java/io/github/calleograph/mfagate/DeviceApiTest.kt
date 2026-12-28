package io.github.calleograph.mfagate

import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.OkHttpClient
import okhttp3.ResponseBody.Companion.asResponseBody
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import io.github.calleograph.mfagate.core.ApiException
import io.github.calleograph.mfagate.core.DecisionBody
import io.github.calleograph.mfagate.core.EnrollBody
import io.github.calleograph.mfagate.core.PushInfo
import io.github.calleograph.mfagate.core.remainingText
import io.github.calleograph.mfagate.net.DeviceAuth
import io.github.calleograph.mfagate.net.HttpDeviceApi
import okio.Buffer
import okio.ForwardingSource
import okio.buffer
import java.time.Instant
import java.util.concurrent.TimeUnit
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

class DeviceApiTest {
    private lateinit var web: MockWebServer
    private lateinit var api: HttpDeviceApi
    private lateinit var auth: DeviceAuth

    @BeforeTest fun up() {
        web = MockWebServer().apply { start() }
        api = HttpDeviceApi("Test/1")
        auth = DeviceAuth(web.url("/base").toString().trimEnd('/'), "dev-1", "c2VjcmV0")
    }

    @AfterTest fun down() = web.shutdown()

    private fun json(body: String, code: Int = 200) = MockResponse().setResponseCode(code).setHeader("Content-Type", "application/json").setBody(body)

    @Test fun `привязка отправляет поля протокола и разбирает ответ`() = runTest {
        web.enqueue(json("""{"device_id":"d1","device_secret":"c2Vj","user":{"login":"ivanov","display_name":"Иванов И."},
            "server":{"name":"MFA Gate","url":"https://mfa.example.org"},"poll_interval":20,"extra":1,
            "push_config":{"fcm":{"project_id":"p","application_id":"1:2:android:3","api_key":"k","sender_id":"2"}}}"""))
        val r = api.enroll(auth.baseUrl, EnrollBody("tok", "Phone", appVersion = "0.2.0", publicKey = "pk", push = PushInfo("none", null)))
        assertEquals("d1", r.deviceId)
        assertEquals("Иванов И.", r.user.displayName)
        assertEquals(20, r.pollInterval)
        assertEquals("2", r.pushConfig?.fcm?.senderId)
        val req = web.takeRequest()
        assertEquals("POST", req.method)
        assertEquals("/base/api/device/v1/enroll", req.path)
        assertNull(req.getHeader("Authorization"))
        val body = Json.parseToJsonElement(req.body.readUtf8()).jsonObject
        assertEquals("android", body["platform"]!!.jsonPrimitive.content)
        assertEquals("pk", body["public_key"]!!.jsonPrimitive.content)
        assertEquals("none", body["push"]!!.jsonObject["provider"]!!.jsonPrimitive.content)
        assertTrue("token" in body["push"]!!.jsonObject) // token: null передаётся явно
    }

    /** Тело, пришедшее позже заголовков, на телефоне роняло приложение: NetworkOnMainThreadException. */
    @Test fun `тело ответа читается не в вызывающем потоке`() = runTest {
        val readers = mutableSetOf<Thread>()
        val spy = OkHttpClient.Builder().addInterceptor { chain ->
            val r = chain.proceed(chain.request())
            val source = object : ForwardingSource(r.body!!.source()) {
                override fun read(sink: Buffer, byteCount: Long): Long { readers += Thread.currentThread(); return super.read(sink, byteCount) }
            }
            r.newBuilder().body(source.buffer().asResponseBody(r.body!!.contentType())).build()
        }.build()
        web.enqueue(json("""{"items":[]}""").setBodyDelay(200, TimeUnit.MILLISECONDS))
        assertTrue(HttpDeviceApi("Test/1", spy).pending(auth, 1).isEmpty())
        assertTrue(readers.isNotEmpty() && Thread.currentThread() !in readers)
    }

    @Test fun `long-poll с заголовком Device`() = runTest {
        web.enqueue(json("""{"items":[{"id":"r1","login":"","resource":"VPN","source_ip":"203.0.113.10","device":"Chrome · Windows","location":null,
            "client":"OpenVPN","created_at":"2026-11-18T21:00:00Z","expires_at":"2026-11-18T21:01:00Z","challenge":"Y2g","status":"pending"}],
            "server_time":"2026-11-18T21:00:20.000000+00:00"}"""))
        val before = System.currentTimeMillis()
        val items = api.pending(auth, 25)
        val after = System.currentTimeMillis()
        assertEquals(1, items.size)
        // таймер по времени сервера: на «сейчас» телефона + поправка осталось ровно 40 с, как бы ни были сбиты часы телефона
        val serverNow = Instant.parse("2026-11-18T21:00:20Z").toEpochMilli()
        assertTrue(items[0].clockOffset in (serverNow - after)..(serverNow - before))
        assertEquals("Осталось 0:40", remainingText(items[0].expiresAtMillis, serverNow))
        assertEquals("203.0.113.10", items[0].sourceIp)
        assertEquals("Chrome · Windows", items[0].device)
        assertEquals("", items[0].login) // организация скрыла учётную запись
        assertEquals(60_000L, items[0].expiresAtMillis!! - items[0].createdAtMillis!!)
        val req = web.takeRequest()
        assertEquals("/base/api/device/v1/requests?status=pending&wait=25", req.path)
        assertEquals("Device dev-1:c2VjcmV0", req.getHeader("Authorization"))
    }

    @Test fun `решение и история`() = runTest {
        web.enqueue(json("""{"status":"approved"}"""))
        assertEquals("approved", api.decide(auth, "r 1", DecisionBody("approve", "c2ln")))
        val req = web.takeRequest()
        assertEquals("/base/api/device/v1/requests/r%201/decision", req.path)
        assertEquals("""{"decision":"approve","signature":"c2ln"}""", req.body.readUtf8())
        assertEquals("1", req.getHeader("X-MFA-Gate-Number"))

        web.enqueue(json("""{"items":[]}"""))
        assertEquals(0, api.history(auth).size)
        assertEquals("/base/api/device/v1/requests?limit=50", web.takeRequest().path)
    }

    @Test fun `сверка числа`() = runTest {
        web.enqueue(json("""{"id":"r1","login":"ivanov","challenge":"Y2g","status":"pending","number_required":true}"""))
        assertTrue(api.request(auth, "r1").numberRequired)
        web.takeRequest()

        web.enqueue(json("""{"code":"wrong_number","message":"Число не совпало. Осталось попыток: 2"}""", 422))
        val wrong = assertFailsWith<ApiException> { api.decide(auth, "r1", DecisionBody("approve", "c2ln", 47)) }
        assertEquals("""{"decision":"approve","signature":"c2ln","number":47}""", web.takeRequest().body.readUtf8())
        assertEquals("Число не совпало. Осталось попыток: 2", wrong.userMessage)
        assertTrue(!wrong.requestClosed)   // можно ввести ещё раз

        web.enqueue(json("""{"code":"number_closed","message":"Запрос закрыт"}""", 422))
        assertTrue(assertFailsWith<ApiException> { api.decide(auth, "r1", DecisionBody("approve", "c2ln", 48)) }.requestClosed)
    }

    @Test fun `ошибки протокола с понятными текстами`() = runTest {
        web.enqueue(json("""{"code":"already_decided","message":"По запросу уже принято решение"}""", 409))
        val e = assertFailsWith<ApiException> { api.decide(auth, "r1", DecisionBody("deny", "x")) }
        assertEquals(409, e.status)
        assertEquals("already_decided", e.code)
        assertTrue(e.requestClosed)
        assertTrue(e.userMessage.contains("уже обработан"))

        web.enqueue(json("""{"code":"device_revoked","message":"Устройство отозвано"}""", 401))
        assertTrue(assertFailsWith<ApiException> { api.pending(auth, 0) }.revoked)

        web.enqueue(json("""{"code":"expired","message":"Время на ответ истекло"}""", 410))
        assertTrue(assertFailsWith<ApiException> { api.request(auth, "r1") }.userMessage.contains("истекло"))

        // незнакомый код — показываем текст сервера
        web.enqueue(json("""{"code":"validation","message":"Проверьте поля формы","fields":[]}""", 422))
        assertEquals("Проверьте поля формы", assertFailsWith<ApiException> { api.history(auth) }.userMessage)

        web.enqueue(json("<html>bad gateway</html>", 502))
        assertEquals(502, assertFailsWith<ApiException> { api.request(auth, "r1") }.status)

        web.enqueue(json("not json"))
        assertEquals("bad_response", assertFailsWith<ApiException> { api.history(auth) }.code)
    }

    @Test fun `перенаправление не выполняется`() = runTest {
        web.enqueue(MockResponse().setResponseCode(302).setHeader("Location", "https://elsewhere.example.net/"))
        assertEquals(302, assertFailsWith<ApiException> { api.history(auth) }.status)
        assertEquals(1, web.requestCount)
    }

    @Test fun `нет связи — статус 0`() = runTest {
        val dead = DeviceAuth("http://127.0.0.1:1", "d", "s")
        assertEquals(0, assertFailsWith<ApiException> { api.history(dead) }.status)
    }

    @Test fun `обратный отсчёт`() {
        assertEquals("Осталось 1:05", remainingText(65_000, 0))
        assertEquals("Срок истёк", remainingText(1_000, 2_000))
        assertNull(remainingText(null, 0))
    }
}
