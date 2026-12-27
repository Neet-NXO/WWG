package io.github.neetnxo.wwg.ui

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.os.Build
import android.provider.Settings
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.core.content.FileProvider
import androidx.core.net.toUri
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.github.neetnxo.wwg.BuildConfig
import io.github.neetnxo.wwg.R
import io.github.neetnxo.wwg.Store
import io.github.neetnxo.wwg.Tunnel
import java.io.File

private enum class Page { Nothing, Advanced, Leave }

@Composable
fun SettingsPage(store: Store) {
    val c = LocalContext.current
    val prefs by store.prefs.collectAsStateWithLifecycle()
    val status by store.status.collectAsStateWithLifecycle()
    val on by Tunnel.running.collectAsStateWithLifecycle()
    val busy by store.gathering.collectAsStateWithLifecycle()
    var open by rememberSaveable { mutableStateOf(Page.Nothing) }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(start = 16.dp, end = 16.dp, bottom = 12.dp), Arrangement.spacedBy(12.dp)) {
        Text(stringResource(R.string.tab_settings), Modifier.padding(start = 4.dp, top = 16.dp), ink.ink, style = Type.title)
        Block {
            // 加入以后由管理员在控制台改名。
            Line(stringResource(R.string.join_name)) { Text(status?.name ?: store.name, color = ink.dim, style = Type.body) }
            Rule()
            Toggle(stringResource(R.string.use_dns), prefs.dns, stringResource(R.string.use_dns_hint)) { store.set("dns" to it) }
            Rule()
            Toggle(stringResource(R.string.local), prefs.lan, stringResource(R.string.local_hint)) { store.set("lan" to it) }
            Rule()
            Toggle(stringResource(R.string.fallback), prefs.fallback, stringResource(R.string.fallback_hint)) { store.set("fallback" to it) }
            Rule()
            Door(stringResource(R.string.advanced)) { open = Page.Advanced }
        }
        Block {
            Door(stringResource(R.string.always_on), hint = stringResource(R.string.always_on_hint)) { c.go(Intent(Settings.ACTION_VPN_SETTINGS)) }
            if (Build.VERSION.SDK_INT >= 33) {
                Rule()
                Door(stringResource(R.string.language), stringResource(R.string.language_name)) {
                    c.go(Intent(Settings.ACTION_APP_LOCALE_SETTINGS, "package:${c.packageName}".toUri()))
                }
            }
            Rule()
            val hint = when {
                busy -> R.string.debug_busy
                on -> R.string.debug_hint
                else -> R.string.debug_off
            }
            Door(stringResource(R.string.debug), hint = stringResource(hint), enabled = !busy) { store.gather { c.share(it) } }
        }
        Block {
            Door(stringResource(R.string.leave), status?.network ?: store.network) { open = Page.Leave }
        }
        Text("WWG ${BuildConfig.VERSION_NAME}", Modifier.padding(horizontal = 4.dp), ink.dim, style = Type.small)
    }

    val close = { open = Page.Nothing }
    when (open) {
        Page.Nothing -> {}
        Page.Advanced -> Drawer(stringResource(R.string.advanced), close) {
            Block {
                Toggle(stringResource(R.string.fec), prefs.fec, stringResource(R.string.fec_hint)) { store.set("fec" to it) }
                Rule()
                Toggle(stringResource(R.string.portmap), prefs.portmap, stringResource(R.string.portmap_hint)) { store.set("portmap" to it) }
                Rule()
                Toggle(stringResource(R.string.remote_test), prefs.remoteTest) { store.set("remote_test" to it) }
                Rule()
                Toggle(stringResource(R.string.remote_jobs), prefs.remoteJobs) { store.set("remote_jobs" to it) }
            }
        }
        Page.Leave -> Drawer(stringResource(R.string.leave), close, stringResource(R.string.leave_sure)) {
            Big(stringResource(R.string.leave), color = ink.bad) {
                close()
                store.leave()
            }
            Big(stringResource(R.string.cancel), solid = false, act = close)
        }
    }
}

/** 有的系统没有这一页，只好退到总的设置。 */
private fun Context.go(i: Intent) = try {
    startActivity(i)
} catch (_: ActivityNotFoundException) {
    startActivity(Intent(Settings.ACTION_SETTINGS))
}

private fun Context.share(f: File) {
    val uri = FileProvider.getUriForFile(this, "$packageName.files", f)
    val send = Intent(Intent.ACTION_SEND).setType("application/zip").putExtra(Intent.EXTRA_STREAM, uri).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
    startActivity(Intent.createChooser(send, null))
}
