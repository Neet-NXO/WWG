package io.github.neetnxo.wwg.ui

import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.net.VpnService
import android.os.Build
import android.widget.Toast
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts.StartActivityForResult
import androidx.annotation.DrawableRes
import androidx.annotation.StringRes
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.github.neetnxo.wwg.R
import io.github.neetnxo.wwg.Store
import io.github.neetnxo.wwg.Tunnel
import kotlinx.coroutines.flow.MutableStateFlow

private enum class Tab(@StringRes val title: Int, @DrawableRes val icon: Int) {
    Link(R.string.tab_link, R.drawable.link),
    Devices(R.string.tab_devices, R.drawable.devices),
    Settings(R.string.tab_settings, R.drawable.settings),
}

@Composable
fun App(store: Store, shared: MutableStateFlow<String>) {
    val joined by store.joined.collectAsStateWithLifecycle()
    val said by store.said.collectAsStateWithLifecycle()
    var tab by rememberSaveable { mutableStateOf(Tab.Link) }
    BackHandler(joined && tab != Tab.Link) { tab = Tab.Link }

    Box(Modifier.fillMaxSize().background(ink.page).safeDrawingPadding(), Alignment.TopCenter) {
        Column(Modifier.widthIn(max = 560.dp).fillMaxSize()) {
            Box(Modifier.weight(1f).fillMaxWidth()) {
                if (!joined) {
                    JoinPage(store, shared)
                } else {
                    when (tab) {
                        Tab.Link -> HomePage(store)
                        Tab.Devices -> DevicesPage(store)
                        Tab.Settings -> SettingsPage(store)
                    }
                }
            }
            if (joined) Tabs(tab) { tab = it }
        }
    }
    if (said.isNotEmpty()) {
        AlertDialog(
            { store.said.value = "" },
            confirmButton = { TextButton({ store.said.value = "" }) { Text(stringResource(android.R.string.ok), style = Type.strong) } },
            text = { Text(said, style = Type.body, color = ink.ink) },
            containerColor = ink.sheet,
        )
    }
}

@Composable
private fun Tabs(now: Tab, go: (Tab) -> Unit) {
    Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 10.dp), Arrangement.spacedBy(6.dp)) {
        for (t in Tab.entries) {
            val on = t == now
            Row(
                Modifier.weight(1f).height(48.dp).clip(CircleShape).background(if (on) ink.ink else Color.Transparent)
                    .selectable(on, role = Role.Tab) { go(t) }.padding(horizontal = 8.dp),
                Arrangement.spacedBy(8.dp, Alignment.CenterHorizontally),
                Alignment.CenterVertically,
            ) {
                Glyph(t.icon, tint = if (on) ink.page else ink.dim)
                Text(stringResource(t.title), color = if (on) ink.page else ink.dim, style = Type.small, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
        }
    }
}

/** 先得到 VPN 许可，再做 [act]。许可只在第一次、或被别的 VPN 应用占用之后才需要问。 */
@Composable
fun permitted(store: Store, act: () -> Unit): () -> Unit {
    val c = LocalContext.current
    val refused = stringResource(R.string.need_vpn)
    val ask = rememberLauncherForActivityResult(StartActivityForResult()) {
        if (it.resultCode == Activity.RESULT_OK) act() else store.said.value = refused
    }
    return { VpnService.prepare(c)?.let(ask::launch) ?: act() }
}

fun Context.copy(text: String) {
    getSystemService(ClipboardManager::class.java).setPrimaryClip(ClipData.newPlainText("", text))
    // 新系统自己会提示。
    if (Build.VERSION.SDK_INT < 33) Toast.makeText(this, R.string.copied, Toast.LENGTH_SHORT).show()
}

fun Context.pasted() = getSystemService(ClipboardManager::class.java).primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(this)?.toString().orEmpty()

@Composable
fun rememberConnect(store: Store): () -> Unit {
    val c = LocalContext.current
    return permitted(store) { Tunnel.start(c) }
}
