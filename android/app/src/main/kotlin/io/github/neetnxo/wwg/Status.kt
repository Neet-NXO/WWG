package io.github.neetnxo.wwg

import org.json.JSONObject

/** 到一台设备或控制器的线路。计数从连上时算起，重新连接后归零。 */
data class Link(
    val up: Boolean,
    val relayed: Boolean,
    val kind: String,
    val carriers: Int,
    val rtt: Double,
    val sent: Long,
    val received: Long,
    /** 线上丢包和补回之后仍缺的，百分比；还没有数据时为空。 */
    val loss: Double?,
    val residual: Double?,
    /** 冗余的比例，百分比；没有开启纠错时为空。 */
    val repair: Double?,
    val cipher: String,
    val to: String,
)

data class Device(
    val id: String,
    val name: String,
    val addrs: List<String>,
    val online: Boolean,
    val link: Link?,
    val routes: List<String>,
    /** 已经接入的它的内网。 */
    val using: List<String>,
    val exit: Boolean,
)

/** 可以选用的出口。 */
data class Exit(val id: String, val name: String, val online: Boolean, val auto: Boolean, val routers: List<String>)

/** 可以接入的内网。 */
data class Lan(val id: String, val name: String, val to: List<String>, val used: Boolean, val via: String)

data class Status(
    /** 节点给出的说明，简体中文。 */
    val state: String,
    val joined: Boolean,
    val id: String,
    val network: String,
    val name: String,
    val addrs: List<String>,
    /** 与控制器（或双端直连的监听端）连着。 */
    val connected: Boolean,
    val control: Link?,
    /** 听从网页控制台的安排。 */
    val managed: Boolean,
    val devices: List<Device>,
    val exits: List<Exit>,
    val lans: List<Lan>,
    /** 正在用全局出口：它的名称，找不到时是空的；没有用时为 null。 */
    val exit: String?,
    val exitOnline: Boolean,
    val logged: Boolean,
    val warnings: List<String>,
) {
    companion object {
        fun of(v: JSONObject): Status {
            val me = v.optJSONObject("me")
            val managed = v.optBoolean("managed")
            val devices = v.optJSONArray("members").objects().map(::device).sortedWith(compareBy({ !it.online }, { it.name }))
            val global = v.optJSONObject("egress")?.optJSONObject("global")
            return Status(
                state = v.optString("state"),
                joined = v.optBoolean("joined"),
                id = v.optString("id"),
                network = v.optString("network"),
                name = me?.optString("name").orEmpty(),
                addrs = me?.optJSONArray("addrs").strings(),
                connected = v.optJSONObject("control")?.optBoolean("up") == true,
                control = v.optJSONObject("control")?.optJSONObject("link")?.let(::link),
                managed = managed,
                devices = devices,
                exits = if (managed) {
                    v.optJSONArray("exits").objects().map {
                        Exit(it.getString("id"), it.getString("name"), it.optBoolean("online"), it.optBoolean("auto"), it.optJSONArray("routers").strings())
                    }
                } else {
                    devices.filter { it.exit }.map { Exit(it.id, it.name, it.online, false, listOf(it.name)) }
                },
                lans = if (managed) {
                    v.optJSONArray("reach").objects().map {
                        Lan(it.getString("id"), it.getString("name"), it.optJSONArray("to").strings(), it.optBoolean("used"), it.text("via"))
                    }
                } else {
                    devices.flatMap { d -> d.routes.map { Lan(it, d.name, listOf(it), it in d.using, if (d.online) d.name else "") } }
                },
                exit = global?.text("name"),
                exitOnline = global?.optBoolean("online") == true,
                logged = v.optBoolean("logged"),
                warnings = v.optJSONArray("warnings").strings(),
            )
        }

        private fun device(m: JSONObject) = Device(
            id = m.getString("id"),
            name = m.getString("name"),
            addrs = m.optJSONArray("addrs").strings(),
            online = m.optBoolean("online"),
            link = m.optJSONObject("link")?.let(::link),
            routes = m.optJSONArray("routes").strings().filterNot { it == "0.0.0.0/0" || it == "::/0" },
            using = m.optJSONArray("using").strings(),
            exit = m.optJSONObject("exit").let { it?.optBoolean("v4") == true || it?.optBoolean("v6") == true },
        )

        private fun link(l: JSONObject): Link {
            val paths = l.optJSONArray("paths").objects()
            val p = paths.firstOrNull { it.optBoolean("active") && !it.optBoolean("dead") } ?: paths.firstOrNull()
            val (expected, gone) = l.optLong("expected") to l.optLong("gone")
            fun share(n: Long) = if (expected > 0) 100.0 * n / expected else null
            return Link(
                up = p != null && !p.optBoolean("dead"),
                relayed = p?.optBoolean("relay") == true,
                kind = p?.optString("kind").orEmpty(),
                carriers = l.optInt("active"),
                rtt = l.optDouble("srtt_ms", 0.0),
                sent = l.optLong("inner_tx"),
                received = l.optLong("inner_rx"),
                loss = share(l.optLong("missed")),
                residual = share(gone),
                repair = l.optDouble("rho").takeIf { l.optBoolean("fec") },
                cipher = l.optString("cipher"),
                to = p?.optString("to").orEmpty(),
            )
        }

        /** 没有这一项和写着 null，都算空的。 */
        private fun JSONObject.text(key: String) = if (isNull(key)) "" else optString(key)
    }
}

/** 速率，每秒字节数。 */
data class Rate(val sent: Double = 0.0, val received: Double = 0.0) {
    operator fun plus(o: Rate) = Rate(sent + o.sent, received + o.received)
}

/** 由前后两次的计数算出各台设备的速率。 */
class Meter {
    private var last = mapOf<String, Pair<Long, Long>>()
    private var at = 0L

    fun read(devices: List<Device>, now: Long): Map<String, Rate> {
        val dt = (now - at) / 1000.0
        val counts = devices.mapNotNull { d -> d.link?.let { d.id to (it.sent to it.received) } }.toMap()
        val rates = counts.mapValues { (id, n) ->
            val old = last[id]
            // 重新连接后计数从头开始。
            if (old == null || dt !in 0.2..10.0 || n.first < old.first || n.second < old.second) {
                Rate()
            } else {
                Rate((n.first - old.first) / dt, (n.second - old.second) / dt)
            }
        }
        last = counts
        at = now
        return rates
    }
}
