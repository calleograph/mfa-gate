package io.github.calleograph.mfagate.ui

import android.app.Activity
import android.net.VpnService
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.github.calleograph.mfagate.R
import io.github.calleograph.mfagate.ui.theme.Glass
import io.github.calleograph.mfagate.ui.theme.Space
import io.github.calleograph.mfagate.vpn.Vpn
import io.github.calleograph.mfagate.vpn.VpnProfile
import io.github.calleograph.mfagate.vpn.VpnState

/** VPN компании: профиль → логин и пароль → второй фактор → подключено. Те же шаги, что в программе для компьютера. */
@Composable
fun VpnScreen() {
    val ctx = LocalContext.current
    val state by Vpn.state.collectAsStateWithLifecycle()
    var profile by remember { mutableStateOf(Vpn.profile(ctx)) }
    var fault by rememberSaveable { mutableStateOf<String?>(null) }
    val pick = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        val text = runCatching { ctx.contentResolver.openInputStream(uri)?.use { it.readNBytesCompat(VpnProfile.MAX + 1).decodeToString() } }.getOrNull().orEmpty()
        val p = VpnProfile.parse(text)
        fault = if (p == null) "Это не профиль MFA Gate. Скачайте его в личном кабинете или попросите у администратора." else null
        if (p != null) { Vpn.save(ctx, p); profile = p }
    }
    val choose = { pick.launch(arrayOf("*/*")) }

    SecureWindow()   // на экране вводятся пароль и код
    ScreenScaffold("VPN") { pad ->
        Column(
            Modifier.fillMaxSize().padding(pad).verticalScroll(rememberScrollState()).imePadding().padding(Space.l),
            horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(Space.l),
        ) {
            val p = profile
            val s = state
            when {
                p == null -> {
                    Hero(R.drawable.ic_vpn, "Добавьте профиль", "Файл .ovpn скачивается в личном кабинете MFA Gate. Его создаёт администратор.")
                    fault?.let { ErrorText(it) }
                    PrimaryButton("Выбрать файл профиля", choose, Modifier.wide())
                }
                s is VpnState.Connecting -> {
                    Hero(if (s.waiting) R.drawable.ic_phone else R.drawable.ic_vpn, if (s.waiting) "Ждём подтверждения" else "Подключаемся", s.text, busy = true)
                    SecondaryButton("Отмена", { Vpn.cancel(ctx) }, Modifier.wide())
                }
                s is VpnState.NeedFactor -> Factor(s)
                s is VpnState.On -> {
                    Hero(R.drawable.ic_shield, "Подключено", p.name, on = true)
                    Card { InfoRow("Логин", Vpn.lastLogin(ctx)); InfoRow("Ваш адрес", s.address, mono = true); InfoRow("Сервер", p.host) }
                    SecondaryButton("Отключиться", { Vpn.cancel(ctx) }, Modifier.wide())
                }
                else -> {
                    Hero(R.drawable.ic_vpn, "Не подключено", p.name)
                    Login(p, fault ?: (s as? VpnState.Off)?.error)
                    Row(horizontalArrangement = Arrangement.spacedBy(Space.s)) {
                        QuietButton("Другой профиль", choose)
                        QuietButton("Удалить профиль", { Vpn.save(ctx, null); profile = null })
                    }
                }
            }
        }
    }
}

private fun java.io.InputStream.readNBytesCompat(max: Int): ByteArray {
    val out = java.io.ByteArrayOutputStream()
    val buf = ByteArray(8192)
    while (out.size() < max) { val n = read(buf); if (n < 0) break; out.write(buf, 0, n) }
    return out.toByteArray()
}

private fun Modifier.wide() = fillMaxWidth().widthIn(max = 480.dp)

@Composable
private fun Hero(icon: Int, title: String, text: String, busy: Boolean = false, on: Boolean = false) {
    val c = MaterialTheme.colorScheme
    Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(Space.s)) {
        Box(Modifier.size(104.dp).padding(Space.xs), contentAlignment = Alignment.Center) {
            if (busy) CircularProgressIndicator(Modifier.fillMaxSize(), strokeWidth = 3.dp)
            Box(Modifier.size(88.dp).background(if (on) c.primary else Glass.colors.panel, CircleShape), contentAlignment = Alignment.Center) {
                Icon(painterResource(icon), null, Modifier.size(40.dp), tint = if (on) c.onPrimary else if (busy) c.primary else c.onSurfaceVariant)
            }
        }
        Text(title, style = MaterialTheme.typography.headlineSmall, color = c.onSurface, textAlign = TextAlign.Center, modifier = Modifier.semantics { heading() })
        Text(text, style = MaterialTheme.typography.bodyMedium, color = c.onSurfaceVariant, textAlign = TextAlign.Center)
    }
}

@Composable
private fun Card(content: @Composable ColumnScope.() -> Unit) = GlassSurface(Modifier.widthIn(max = 480.dp)) {
    Column(Modifier.fillMaxWidth().padding(Space.l), verticalArrangement = Arrangement.spacedBy(Space.m), content = content)
}

@Composable
private fun Login(p: VpnProfile, error: String?) {
    val ctx = LocalContext.current
    var login by rememberSaveable(p.host) { mutableStateOf(Vpn.lastLogin(ctx)) }
    var password by remember { mutableStateOf("") }
    val go = { Vpn.connect(ctx, login.trim(), password); password = "" }
    // Android один раз спрашивает, доверяет ли человек приложению управление VPN
    val consent = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { if (it.resultCode == Activity.RESULT_OK) go() }
    val submit = { if (login.isNotBlank() && password.isNotEmpty()) VpnService.prepare(ctx)?.let(consent::launch) ?: go() }
    Card {
        OutlinedTextField(login, { login = it.take(256) }, Modifier.fillMaxWidth(), label = { Text("Логин") }, singleLine = true,
            keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, keyboardType = KeyboardType.Email, imeAction = ImeAction.Next))
        OutlinedTextField(password, { password = it.take(256) }, Modifier.fillMaxWidth(), label = { Text("Пароль") }, singleLine = true,
            supportingText = { Text("Как на рабочем компьютере") }, visualTransformation = PasswordVisualTransformation(),
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, imeAction = ImeAction.Go), keyboardActions = KeyboardActions(onGo = { submit() }))
        error?.let { ErrorText(it) }
        PrimaryButton("Подключиться", { submit() }, Modifier.fillMaxWidth(), enabled = login.isNotBlank() && password.isNotEmpty())
    }
}

private val ASK = linkedMapOf("push" to "Запрос в приложении", "telegram" to "Подтвердить в Telegram", "max" to "Подтвердить в MAX")

@Composable
private fun Factor(s: VpnState.NeedFactor) {
    val ctx = LocalContext.current
    val methods = s.challenge.methods
    val asks = ASK.filterKeys { it in methods }
    var byCode by rememberSaveable(s.challenge.cookie) { mutableStateOf(asks.isEmpty()) }
    if (!byCode) {
        Hero(R.drawable.ic_shield, "Подтвердите, что это вы", "Пароль верный. Выберите второй фактор.")
        Card {
            asks.entries.forEachIndexed { i, (method, label) ->
                val choose = { Vpn.answer(ctx, method) }
                if (i == 0) PrimaryButton(label, choose, Modifier.fillMaxWidth()) else SecondaryButton(label, choose, Modifier.fillMaxWidth())
            }
            if ("totp" in methods) SecondaryButton("Ввести код", { byCode = true }, Modifier.fillMaxWidth())
        }
    } else {
        var code by rememberSaveable { mutableStateOf("") }
        val send = { if (code.length == 6) Vpn.answer(ctx, code) }
        Hero(R.drawable.ic_code, "Введите код", "Шесть цифр из приложения-аутентификатора")
        Card {
            OutlinedTextField(code, { v -> code = v.filter(Char::isDigit).take(6) }, Modifier.fillMaxWidth(), label = { Text("Код") }, singleLine = true,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword, imeAction = ImeAction.Done), keyboardActions = KeyboardActions(onDone = { send() }))
            PrimaryButton("Подтвердить", { send() }, Modifier.fillMaxWidth(), enabled = code.length == 6)
        }
        if (asks.isNotEmpty()) QuietButton("Другой способ", { byCode = false })
    }
    QuietButton("Отмена", { Vpn.cancel(ctx) })
}
