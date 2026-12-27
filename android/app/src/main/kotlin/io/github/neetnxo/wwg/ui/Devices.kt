package io.github.neetnxo.wwg.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.github.neetnxo.wwg.Device
import io.github.neetnxo.wwg.Link
import io.github.neetnxo.wwg.NONE
import io.github.neetnxo.wwg.R
import io.github.neetnxo.wwg.Rate
import io.github.neetnxo.wwg.Store
import io.github.neetnxo.wwg.Trial
import io.github.neetnxo.wwg.ms
import io.github.neetnxo.wwg.pct
import io.github.neetnxo.wwg.rate

/** 设备多于这个数才显示搜索框。 */
private const val MANY = 8

@Composable
fun DevicesPage(store: Store) {
    val status by store.status.collectAsStateWithLifecycle()
    val rates by store.rates.collectAsStateWithLifecycle()
    var open by rememberSaveable { mutableStateOf("") }
    var find by rememberSaveable { mutableStateOf("") }
    val all = status?.devices.orEmpty()

    Column(Modifier.fillMaxSize().padding(horizontal = 16.dp)) {
        Row(Modifier.fillMaxWidth().padding(start = 4.dp, end = 4.dp, top = 16.dp, bottom = 12.dp), Arrangement.spacedBy(12.dp)) {
            Text(stringResource(R.string.tab_devices), Modifier.weight(1f).alignByBaseline(), ink.ink, style = Type.title)
            if (all.isNotEmpty()) {
                Text(stringResource(R.string.devices_online, all.count { it.online }, all.size), Modifier.alignByBaseline(), ink.dim, style = Type.number)
            }
        }
        if (all.isEmpty()) {
            Text(stringResource(if (status == null) R.string.devices_off else R.string.devices_empty), Modifier.padding(4.dp), ink.dim, style = Type.body)
            return@Column
        }
        if (all.size > MANY) Entry(find, { find = it }, stringResource(R.string.find), Modifier.padding(bottom = 10.dp))
        val shown = all.filter { d -> find.isBlank() || d.name.contains(find.trim(), true) || d.addrs.any { it.contains(find.trim()) } }
        LazyColumn(Modifier.clip(RoundedCornerShape(14.dp))) {
            items(shown, { it.id }) { d ->
                Column(Modifier.background(ink.sheet)) {
                    DeviceRow(d, rates[d.id] ?: Rate()) { open = d.id }
                    if (d != shown.last()) Rule()
                }
            }
        }
    }
    all.firstOrNull { it.id == open }?.let { d ->
        DeviceSheet(store, d, rates[d.id] ?: Rate()) {
            open = ""
            store.endTest()
        }
    }
}

@Composable
private fun DeviceRow(d: Device, now: Rate, open: () -> Unit) =
    Row(
        Modifier.fillMaxWidth().clickable(role = Role.Button, onClick = open).heightIn(min = 64.dp).padding(horizontal = 16.dp, vertical = 10.dp),
        Arrangement.spacedBy(12.dp),
        Alignment.CenterVertically,
    ) {
        Box(Modifier.size(8.dp).background(if (d.online) ink.good else ink.strong, CircleShape))
        Column(Modifier.weight(1f)) {
            Text(d.name, color = if (d.online) ink.ink else ink.dim, style = Type.strong, maxLines = 1, overflow = TextOverflow.Ellipsis)
            Text(d.addrs.firstOrNull().orEmpty(), color = ink.dim, style = Type.mono, maxLines = 1)
        }
        Column(horizontalAlignment = Alignment.End) {
            val link = d.link?.takeIf { it.up }
            if (link == null) {
                Text(stringResource(if (d.online) R.string.idle else R.string.offline), color = ink.dim, style = Type.small)
            } else {
                Text(path(link) + "  " + ms(link.rtt), color = ink.ink, style = Type.number)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(rate(now.sent), color = if (now.sent > 0) ink.tx else ink.dim, style = Type.small)
                    Text(rate(now.received), color = if (now.received > 0) ink.rx else ink.dim, style = Type.small)
                }
            }
        }
    }

@Composable
private fun path(l: Link) = stringResource(if (l.relayed) R.string.relay else R.string.direct)

@Composable
private fun DeviceSheet(store: Store, d: Device, now: Rate, close: () -> Unit) = Drawer(d.name, close) {
    val c = LocalContext.current
    val trial by store.trial.collectAsStateWithLifecycle()
    Block {
        d.addrs.forEachIndexed { i, a ->
            if (i > 0) Rule()
            Row(
                Modifier.fillMaxWidth().clickable(onClickLabel = stringResource(android.R.string.copy)) { c.copy(a) }.heightIn(min = 48.dp).padding(horizontal = 16.dp),
                Arrangement.SpaceBetween,
                Alignment.CenterVertically,
            ) {
                Text(a, Modifier.weight(1f), ink.ink, style = Type.mono)
                Glyph(R.drawable.copy, Modifier.size(16.dp))
            }
        }
    }
    val l = d.link?.takeIf { it.up }
    if (l != null) {
        Block {
            Column(Modifier.padding(horizontal = 16.dp, vertical = 8.dp)) {
                Fact(stringResource(R.string.path), path(l) + "  " + l.kind.uppercase() + if (l.carriers > 1) " × ${l.carriers}" else "")
                Fact(stringResource(R.string.latency), ms(l.rtt))
                Fact(stringResource(R.string.sent), rate(now.sent), ink.tx)
                Fact(stringResource(R.string.received), rate(now.received), ink.rx)
                Fact(stringResource(R.string.loss), pct(l.loss), ink.raw)
                Fact(stringResource(R.string.residual), pct(l.residual), ink.fixed)
                Fact(stringResource(R.string.encryption), if (l.cipher == "aes") "AES-256-GCM" else "ChaCha20-Poly1305")
                if (d.routes.isNotEmpty()) Fact(stringResource(R.string.shares), d.routes.joinToString("\n"), style = Type.mono)
            }
        }
    } else {
        Text(stringResource(if (d.online) R.string.idle else R.string.offline), Modifier.padding(horizontal = 4.dp), ink.dim, style = Type.body)
    }
    if (d.online) Speedometer(trial?.takeIf { it.node == d.id }, { store.test(d) }, store::endTest)
}

@Composable
private fun Speedometer(t: Trial?, start: () -> Unit, stop: () -> Unit) {
    if (t != null) {
        Block {
            Column(Modifier.padding(horizontal = 16.dp, vertical = 8.dp)) {
                when {
                    t.failed.isNotEmpty() -> Text(t.failed, Modifier.padding(vertical = 6.dp), ink.bad, style = Type.body)
                    t.done -> {
                        Fact(stringResource(R.string.latency), t.rtt?.let(::ms) ?: NONE)
                        Fact(stringResource(R.string.sent), t.up?.let(::rate) ?: NONE, ink.tx, Type.strong)
                        Fact(stringResource(R.string.received), t.down?.let(::rate) ?: NONE, ink.rx, Type.strong)
                    }
                    else -> {
                        val (name, color) = when (t.phase) {
                            "up" -> R.string.test_up to ink.tx
                            "down" -> R.string.test_down to ink.rx
                            else -> R.string.test_idle to null
                        }
                        Fact(stringResource(name), if (color == null) "…" else rate(t.live), color, Type.strong)
                    }
                }
            }
        }
    }
    if (t != null && !t.done) {
        Big(stringResource(R.string.test_stop), solid = false, act = stop)
    } else {
        Big(stringResource(R.string.test), solid = false, act = start)
        Text(stringResource(R.string.test_cost), Modifier.padding(horizontal = 4.dp), ink.dim, style = Type.small)
    }
}
