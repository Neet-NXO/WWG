package io.github.neetnxo.wwg

import android.app.Application
import android.content.Context
import android.os.SystemClock
import android.util.Base64
import androidx.core.content.edit
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

/** 一次测速。结果是每秒字节数。 */
data class Trial(
    val node: String,
    val phase: String = "",
    val live: Double = 0.0,
    val up: Double? = null,
    val down: Double? = null,
    val rtt: Double? = null,
    val done: Boolean = false,
    val failed: String = "",
)

/** 界面要显示的内容，和它能做的事。 */
class Store(app: Application) : AndroidViewModel(app) {
    private val c: Context get() = getApplication()
    private val node = Tunnel.node(app)
    private val kept = app.getSharedPreferences("app", Context.MODE_PRIVATE)
    private val prefsFile = Tunnel.state(app).resolve("prefs.json")

    /** 节点的状态；没有在运行，或者还没有问到时为空。 */
    val status = MutableStateFlow<Status?>(null)
    val rates = MutableStateFlow<Map<String, Rate>>(emptyMap())

    /** 最近一分钟的合计速率，旧的在前。 */
    val trace = MutableStateFlow<List<Rate>>(emptyList())
    val prefs = MutableStateFlow(Prefs.of(JSONObject()))
    val trial = MutableStateFlow<Trial?>(null)

    /** 要告诉用户的一句话。 */
    val said = MutableStateFlow("")

    /** 已经加入了网络。节点没有在运行时也要知道，所以记下来。 */
    val joined = MutableStateFlow(kept.getBoolean("joined", false))
    val network get() = kept.getString("network", "").orEmpty()
    val name get() = kept.getString("name", "").orEmpty()
    val gathering = MutableStateFlow(false)
    private var testing: Job? = null

    /** 界面可见时才调用：每秒问一次状态。 */
    suspend fun watch() = Tunnel.running.collectLatest { on ->
        status.value = null
        rates.value = emptyMap()
        trace.value = emptyList()
        if (!on) {
            prefs.value = saved()
            return@collectLatest
        }
        val meter = Meter()
        while (true) {
            try {
                prefs.value = Prefs.of(node.call("prefs").getJSONObject("prefs"))
                val now = Status.of(node.call("status"))
                note(now)
                val each = meter.read(now.devices, SystemClock.elapsedRealtime())
                rates.value = each
                trace.value = (trace.value + each.values.fold(Rate(), Rate::plus)).takeLast(TRACE)
                status.value = now
                delay(1000)
            } catch (_: IOException) {
                delay(100) // 正在启动，或者正在停下
            }
        }
    }

    private fun note(s: Status) {
        // 等待批准时也算没有加入；连不上控制器不算。
        if (s.joined) {
            if (!joined.value || s.network != network || s.name != name) {
                kept.edit { putBoolean("joined", true).putString("network", s.network).putString("name", s.name) }
            }
            joined.value = true
        } else if (s.refused || s.state == NOT_JOINED) {
            forget()
        }
    }

    private fun forget() {
        if (joined.value) kept.edit { remove("joined").remove("network").remove("name") }
        joined.value = false
    }

    private fun act(what: suspend () -> Unit) = viewModelScope.launch {
        try {
            what()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Refused) {
            said.value = c.say(e.message.orEmpty())
        } catch (e: Exception) {
            said.value = c.getString(R.string.failed) + "\n" + (e.message ?: e)
        }
    }

    /** 加入之前要先得到 VPN 许可。 */
    fun join(code: String, name: String) = act {
        Tunnel.start(c)
        node.ready()
        try {
            // 上一次没有加入成的先忘掉。
            node.call("leave")
            node.call("join", "code" to code, "name" to name)
        } catch (e: Refused) {
            Tunnel.stop(c)
            throw e
        }
    }

    fun leave() = act {
        val was = Tunnel.running.value
        if (!was) Tunnel.start(c)
        node.ready()
        node.call("leave")
        forget()
        Tunnel.stop(c)
    }

    fun set(vararg what: Pair<String, Any>) = act {
        val new = JSONObject().apply { what.forEach { put(it.first, it.second) } }
        if (!Tunnel.running.value) {
            withContext(Dispatchers.IO) { save(new) }
            prefs.value = saved()
            return@act
        }
        val restart = node.call("set", "prefs" to new).optBoolean("restart")
        prefs.value = Prefs.of(node.call("prefs").getJSONObject("prefs"))
        if (restart) {
            Tunnel.stop(c)
            Tunnel.running.first { !it }
            Tunnel.start(c)
        }
    }

    /** 节点没有在运行时，它的设置就是这个文件。 */
    private suspend fun saved() = withContext(Dispatchers.IO) { Prefs.of(read()) }

    private fun read() = if (prefsFile.exists()) JSONObject(prefsFile.readText()) else JSONObject()

    private fun save(new: JSONObject) {
        val all = read()
        new.keys().forEach { all.put(it, new.get(it)) }
        prefsFile.parentFile?.mkdirs()
        val tmp = File(prefsFile.path + ".new")
        tmp.writeText(all.toString(2))
        if (!tmp.renameTo(prefsFile)) throw IOException("prefs.json")
    }

    fun test(d: Device) {
        testing?.cancel()
        testing = viewModelScope.launch {
            var t = Trial(d.id)
            trial.value = t
            val req = JSONObject().put("cmd", "test").put("node", d.id).put("secs", SECS)
            try {
                val end = patiently {
                    node.call(req) { v ->
                        t = t.copy(phase = v.optString("phase"), live = v.optDouble("mbps", 0.0) * 125e3)
                        trial.value = t
                    }
                }
                val r = end.getJSONObject("report")
                fun way(k: String) = r.optJSONObject(k)?.optDouble("rate")?.times(125e3)
                trial.value = t.copy(up = way("up"), down = way("down"), rtt = r.optJSONObject("idle")?.optDouble("mean"), done = true)
            } catch (e: Refused) {
                trial.value = t.copy(failed = c.say(e.message.orEmpty()), done = true)
            } catch (e: IOException) {
                trial.value = t.copy(failed = c.getString(R.string.failed), done = true)
            }
        }
    }

    fun endTest() {
        testing?.cancel()
        trial.value = null
    }

    /** 没有流量的设备之间不连接，第一次要等它连上。 */
    private suspend fun <T> patiently(what: suspend () -> T): T {
        repeat(40) {
            try {
                return what()
            } catch (e: Refused) {
                if ("正在连接" !in e.message.orEmpty()) throw e
                delay(250)
            }
        }
        return what()
    }

    /** 收集诊断资料，打成 zip，交给 [share]。节点没有运行时只有手机这边的。 */
    fun gather(share: (File) -> Unit) = act {
        if (gathering.value) return@act
        gathering.value = true
        try {
            val file = withContext(Dispatchers.IO) {
                val dir = c.cacheDir.resolve("debug").apply { deleteRecursively(); mkdirs() }
                val got = ByteArrayOutputStream()
                if (Tunnel.running.value) {
                    // 一段一段送来的 zip；公网 IP 已经换成代号，发给别人也不会泄漏。
                    node.call(JSONObject().put("cmd", "debug").put("hide", "public")) { got.write(Base64.decode(it.optString("data"), Base64.DEFAULT)) }
                }
                dir.resolve("wwg-debug.zip").also { it.writeBytes(pack(got.toByteArray(), phone(c))) }
            }
            share(file)
        } finally {
            gathering.value = false
        }
    }

    companion object {
        const val TRACE = 60
        private const val SECS = 8
    }
}
