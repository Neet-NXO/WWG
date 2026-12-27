package io.github.neetnxo.wwg

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import io.github.neetnxo.wwg.ui.App
import io.github.neetnxo.wwg.ui.Look
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch

class MainActivity : ComponentActivity() {
    private val store: Store by viewModels()

    /** 从别的应用分享过来的加入码。 */
    private val shared = MutableStateFlow("")

    override fun onCreate(saved: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(saved)
        if (saved == null) take(intent)
        // 看不到界面时就不再问状态。
        lifecycleScope.launch { repeatOnLifecycle(Lifecycle.State.STARTED) { store.watch() } }
        setContent { Look { App(store, shared) } }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        take(intent)
    }

    private fun take(i: Intent) {
        if (i.action == Intent.ACTION_SEND) shared.value = joinCode(i.getStringExtra(Intent.EXTRA_TEXT).orEmpty())
    }
}

private val CODE = Regex("wwg1-[a-z0-9-]+", RegexOption.IGNORE_CASE)

/** 从粘贴或分享来的一段文字里取出加入码，例如整条 `wwg join …` 命令；没有时原样返回。 */
fun joinCode(text: String) = CODE.find(text)?.value ?: text.trim()
