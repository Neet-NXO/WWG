package io.github.neetnxo.wwg.ui

import androidx.compose.foundation.Image
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.github.neetnxo.wwg.EXIT_AUTO
import io.github.neetnxo.wwg.EXIT_OFF
import io.github.neetnxo.wwg.Lan
import io.github.neetnxo.wwg.NONE
import io.github.neetnxo.wwg.Prefs
import io.github.neetnxo.wwg.R
import io.github.neetnxo.wwg.Rate
import io.github.neetnxo.wwg.Status
import io.github.neetnxo.wwg.Store
import io.github.neetnxo.wwg.Tunnel
import io.github.neetnxo.wwg.choose
import io.github.neetnxo.wwg.rateParts
import io.github.neetnxo.wwg.say

private enum class Open { Nothing, Exits, Lans, Notes }

@Composable
fun HomePage(store: Store) {
    val c = LocalContext.current
    val on by Tunnel.running.collectAsStateWithLifecycle()
    val problem by Tunnel.problem.collectAsStateWithLifecycle()
    val status by store.status.collectAsStateWithLifecycle()
    val trace by store.trace.collectAsStateWithLifecycle()
    val prefs by store.prefs.collectAsStateWithLifecycle()
    var open by rememberSaveable { mutableStateOf(Open.Nothing) }
    val s = status

    Column(Modifier.fillMaxSize().padding(horizontal = 16.dp)) {
        Column(Modifier.weight(1f).verticalScroll(rememberScrollState())) {
            Row(Modifier.padding(start = 4.dp, top = 16.dp), Arrangement.spacedBy(8.dp), Alignment.CenterVertically) {
                Image(painterResource(R.drawable.logo), null, Modifier.size(22.dp))
                Text(s?.network ?: store.network, color = ink.dim, style = Type.strong, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
            val state = when {
                !on -> stringResource(R.string.off)
                s == null -> stringResource(R.string.starting)
                else -> c.say(s.state)
            }
            // “已连接”用大字；出了问题时是一整句话，字号小一些。
            Text(state, Modifier.padding(start = 4.dp, top = 18.dp), ink.ink, style = if (state.length > 24) Type.title else Type.state)
            if (!on && problem.isNotEmpty()) Text(c.say(problem), Modifier.padding(start = 4.dp, top = 6.dp), ink.bad, style = Type.small)
            Mine(s?.name ?: store.name, s?.addrs?.firstOrNull())

            val now = trace.lastOrNull() ?: Rate()
            Row(Modifier.fillMaxWidth().padding(start = 4.dp, end = 4.dp, top = 22.dp), Arrangement.SpaceBetween) {
                Speed(stringResource(R.string.sent), now.sent, ink.tx, on)
                Speed(stringResource(R.string.received), now.received, ink.rx, on, Alignment.End)
            }
            Band(trace, Modifier.fillMaxWidth().height(150.dp).padding(top = 10.dp))

            Spacer(Modifier.height(18.dp))
            Block {
                // 选的是控制台里的出口时，显示它在那里的名称，而不是背后的设备。
                val exit = s?.exit?.let { name -> s.exits.firstOrNull { it.id == prefs.exit }?.name ?: name }
                val down = s?.exit != null && !s.exitOnline && !prefs.fallback
                Door(
                    stringResource(R.string.exit),
                    if (s == null) NONE else exit?.ifEmpty { NONE } ?: stringResource(R.string.exit_none),
                    if (down) stringResource(R.string.exit_down, exit.orEmpty().ifEmpty { NONE }) else "",
                    warn = true,
                    enabled = s != null,
                ) { open = Open.Exits }
                Rule()
                val lans = s?.lans.orEmpty()
                Door(
                    stringResource(R.string.lans),
                    when {
                        s == null -> NONE
                        lans.isEmpty() -> stringResource(R.string.lans_none)
                        else -> stringResource(R.string.lans_used, lans.count { it.used }, lans.size)
                    },
                    enabled = s != null,
                ) { open = Open.Lans }
                if (!s?.warnings.isNullOrEmpty()) {
                    Rule()
                    Door(stringResource(R.string.notes), s.warnings.size.toString()) { open = Open.Notes }
                }
            }
            Spacer(Modifier.height(16.dp))
        }
        val start = rememberConnect(store)
        if (on) Big(stringResource(R.string.disconnect), solid = false) { Tunnel.stop(c) } else Big(stringResource(R.string.connect), act = start)
    }
    if (s != null) {
        val close = { open = Open.Nothing }
        when (open) {
            Open.Nothing -> {}
            Open.Exits -> Exits(s, prefs, close) {
                store.set("exit" to it)
                close()
            }
            Open.Lans -> Lans(s, close) { lan, use -> store.set(s.choose(prefs, lan, use)) }
            Open.Notes -> Drawer(stringResource(R.string.notes), close) {
                Block {
                    s.warnings.forEachIndexed { i, w ->
                        if (i > 0) Rule()
                        Line(c.say(w))
                    }
                }
            }
        }
    }
}

@Composable
private fun Mine(name: String, addr: String?) {
    val c = LocalContext.current
    Row(
        Modifier.then(if (addr != null) Modifier.clickable(onClickLabel = stringResource(android.R.string.copy)) { c.copy(addr) } else Modifier).padding(4.dp),
        Arrangement.spacedBy(8.dp),
        Alignment.CenterVertically,
    ) {
        Text(name, Modifier.weight(1f, fill = false), ink.dim, style = Type.body, maxLines = 1, overflow = TextOverflow.Ellipsis)
        if (addr != null) {
            Text(addr, color = ink.dim, style = Type.mono, maxLines = 1)
            Glyph(R.drawable.copy, Modifier.size(16.dp))
        }
    }
}

@Composable
private fun Speed(name: String, bytes: Double, color: Color, on: Boolean, side: Alignment.Horizontal = Alignment.Start) {
    val (n, unit) = rateParts(bytes)
    Column(horizontalAlignment = side) {
        Text(name, color = ink.dim, style = Type.small)
        Row(horizontalArrangement = Arrangement.spacedBy(5.dp)) {
            Text(if (on) n else NONE, Modifier.alignByBaseline(), if (on && bytes > 0) color else ink.dim, style = Type.figure)
            if (on) Text(unit, Modifier.alignByBaseline(), ink.dim, style = Type.small)
        }
    }
}

@Composable
private fun Exits(s: Status, prefs: Prefs, close: () -> Unit, choose: (String) -> Unit) = Drawer(stringResource(R.string.exit), close, stringResource(R.string.exit_hint)) {
    val off = if (s.managed) EXIT_OFF else ""
    Block {
        if (s.managed) {
            val by = s.exits.any { it.auto }
            Choice(stringResource(if (by) R.string.exit_by_network else R.string.exit_by_network_none), prefs.exit.isEmpty()) { choose("") }
            Rule()
        }
        Choice(stringResource(R.string.exit_none), prefs.exit == off || prefs.exit == EXIT_OFF) { choose(off) }
        if (s.exits.isNotEmpty()) {
            Rule()
            Choice(stringResource(R.string.exit_auto), prefs.exit == EXIT_AUTO) { choose(EXIT_AUTO) }
        }
        for (e in s.exits) {
            Rule()
            val hint = when {
                !e.online -> stringResource(R.string.offline)
                e.routers.isNotEmpty() && e.routers != listOf(e.name) -> e.routers.joinToString()
                else -> ""
            }
            Choice(e.name, prefs.exit == e.id || prefs.exit == e.name, hint, warn = !e.online) { choose(e.id) }
        }
    }
    if (s.exits.isEmpty()) Text(stringResource(R.string.exit_empty), Modifier.padding(horizontal = 4.dp), ink.dim, style = Type.small)
}

@Composable
private fun Lans(s: Status, close: () -> Unit, use: (Lan, Boolean) -> Unit) = Drawer(stringResource(R.string.lans), close) {
    if (s.lans.isEmpty()) {
        Text(stringResource(R.string.lans_empty), Modifier.padding(horizontal = 4.dp), ink.dim, style = Type.body)
        return@Drawer
    }
    Block {
        s.lans.forEachIndexed { i, l ->
            if (i > 0) Rule()
            val via = if (l.via.isEmpty()) stringResource(R.string.offline) else stringResource(R.string.via, l.via)
            Toggle(l.name, l.used, l.to.joinToString() + "\n" + via) { use(l, it) }
        }
    }
}
