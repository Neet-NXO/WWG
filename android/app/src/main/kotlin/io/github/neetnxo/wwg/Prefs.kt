package io.github.neetnxo.wwg

import org.json.JSONArray
import org.json.JSONObject

/** 出口设置里有特别意思的两个值，其余是成员或出口的编号。空的表示按网络的安排。 */
const val EXIT_AUTO = "auto"
const val EXIT_OFF = "off"

/** 界面上能改的设置，名称与节点的 prefs.json 相同。没有写的按节点的默认值。 */
data class Prefs(
    val name: String,
    val exit: String,
    val skip: List<String>,
    val lans: List<String>,
    val dns: Boolean,
    val lan: Boolean,
    val fallback: Boolean,
    val fec: Boolean,
    val portmap: Boolean,
    val remoteTest: Boolean,
    val remoteJobs: Boolean,
) {
    companion object {
        fun of(v: JSONObject) = Prefs(
            name = v.optString("name"),
            exit = v.optString("exit"),
            skip = v.optJSONArray("skip").strings(),
            lans = v.optJSONArray("lans").strings(),
            dns = v.optBoolean("dns", true),
            lan = v.optBoolean("lan", true),
            fallback = v.optBoolean("fallback"),
            fec = v.optBoolean("fec", true),
            portmap = v.optBoolean("portmap", true),
            remoteTest = v.optBoolean("remote_test", true),
            remoteJobs = v.optBoolean("remote_jobs"),
        )
    }
}

/**
 * 接入或不接入 [lan]：要写进设置的那一项和它的新内容。
 *
 * 听从控制台时默认全部接入，记下不要的；否则默认都不接入，记下要的。`*` 表示全部。
 */
fun Status.choose(prefs: Prefs, lan: Lan, on: Boolean): Pair<String, JSONArray> {
    val listed = if (managed) !on else on
    val old = if (managed) prefs.skip else prefs.lans
    // 记的可能是编号、名称或整台设备，一律换成逐个列出，只动这一个。
    val now = lans.filter { if (it.id == lan.id) listed else it.used != managed }.map { it.id }
    // 设备离线等原因，这里看不到的不能顺手删掉。
    val seen = lans.flatMap { listOf(it.id, it.name) } + devices.flatMap { listOf(it.id, it.name) } + "*"
    return (if (managed) "skip" else "lans") to JSONArray((now + old.filter { it !in seen }).distinct())
}
