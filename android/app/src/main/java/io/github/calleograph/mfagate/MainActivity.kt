package io.github.calleograph.mfagate

import android.content.Intent
import android.os.Bundle
import android.os.SystemClock
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.fragment.app.FragmentActivity
import kotlinx.coroutines.flow.MutableStateFlow
import io.github.calleograph.mfagate.push.Notifier
import io.github.calleograph.mfagate.ui.AppRoot
import io.github.calleograph.mfagate.ui.theme.MfaGateTheme

/** Единственная Activity. FragmentActivity нужна BiometricPrompt. */
class MainActivity : FragmentActivity() {
    private val openRequest = MutableStateFlow<Pair<String, String>?>(null)
    private val enrollLink = MutableStateFlow<String?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        if (savedInstanceState == null) handle(intent)
        val app = application as App
        setContent { MfaGateTheme { AppRoot(app, openRequest, enrollLink) } }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handle(intent)
    }

    private fun handle(intent: Intent?) {
        if (intent?.action == Intent.ACTION_VIEW) enrollLink.value = intent.dataString
        val a = intent?.getStringExtra(Notifier.EXTRA_ACCOUNT) ?: return
        val r = intent.getStringExtra(Notifier.EXTRA_REQUEST) ?: return
        openRequest.value = a to r
    }

    override fun onStart() {
        super.onStart()
        val app = application as App
        // повторная блокировка после 30 с в фоне (короткие уходы — системный запрос PIN, сканер — не блокируют)
        if (app.vault.appLock && app.stoppedAt != 0L && SystemClock.elapsedRealtime() - app.stoppedAt > 30_000) app.locked.value = true
    }

    override fun onStop() {
        super.onStop()
        (application as App).stoppedAt = SystemClock.elapsedRealtime()
    }
}
