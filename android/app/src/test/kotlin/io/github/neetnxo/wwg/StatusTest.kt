package io.github.neetnxo.wwg

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

private const val LINK = """{"inner_tx":1000,"inner_rx":2000,"expected":200,"missed":3,"gone":0,"fec":true,"rho":4.5,"srtt_ms":21.5,"active":2,"cipher":"aes",
    "paths":[{"kind":"tcp","relay":true,"active":false,"dead":true,"to":"1.2.3.4:5"},{"kind":"udp","relay":false,"active":true,"dead":false,"to":"5.6.7.8:9"}]}"""
private const val FREE = """{"state":"已连接","joined":true,"id":"aa","network":"home","managed":false,"me":{"name":"phone","addrs":["100.64.0.2","fd00::2"]},
    "control":{"up":true,"link":$LINK},"warnings":["w"],"egress":{"global":null},"members":[
    {"id":"02","name":"nas","addrs":["100.64.0.3"],"online":false,"routes":["10.0.0.0/8"],"using":[],"exit":{"v4":false,"v6":false}},
    {"id":"01","name":"pc","addrs":["100.64.0.1"],"online":true,"routes":["192.168.77.0/24","0.0.0.0/0"],"using":["192.168.77.0/24"],"exit":{"v4":true,"v6":false},"link":$LINK}]}"""
private const val MANAGED = """{"state":"已连接","joined":true,"managed":true,"me":{"name":"phone","addrs":[]},"members":[],
    "egress":{"global":{"name":"东京","online":false}},
    "exits":[{"id":"e1","name":"东京","auto":true,"online":false,"routers":["tokyo"]}],
    "reach":[{"id":"r1","name":"打印机","to":["10.1.0.9/32"],"used":true,"via":"office"},{"id":"r2","name":"仓库","to":["10.2.0.0/16"],"used":false,"via":null}]}"""

class StatusTest {
    private val free = Status.of(JSONObject(FREE))
    private val managed = Status.of(JSONObject(MANAGED))
    private fun prefs(text: String = "{}") = Prefs.of(JSONObject(text))

    @Test
    fun `没有控制台时，出口和内网从成员表里来`() {
        assertEquals(listOf("pc", "nas"), free.devices.map { it.name }) // 在线的在前
        assertEquals(listOf("01"), free.exits.map { it.id })
        assertEquals(listOf(Lan("192.168.77.0/24", "pc", listOf("192.168.77.0/24"), true, "pc"), Lan("10.0.0.0/8", "nas", listOf("10.0.0.0/8"), false, "")), free.lans)
        assertNull(free.exit)
        assertTrue(free.connected)
    }

    @Test
    fun `线路取正在用的那条`() {
        val l = free.devices[0].link!!
        assertEquals(listOf("udp", false, true, 2), listOf(l.kind, l.relayed, l.up, l.carriers))
        assertEquals(1.5, l.loss!!, 1e-9)
        assertEquals(0.0, l.residual!!, 1e-9)
    }

    @Test
    fun `有控制台时照它的安排`() {
        assertEquals(listOf("东京"), managed.exits.map { it.name })
        assertEquals("东京", managed.exit)
        assertFalse(managed.exitOnline)
        assertEquals(listOf("office", ""), managed.lans.map { it.via })
    }

    @Test
    fun `接入和不接入只动选的那一个`() {
        val (pc, nas) = free.lans
        fun choose(old: String, lan: Lan, on: Boolean) = free.choose(prefs(old), lan, on).let { "${it.first} ${it.second}" }
        assertEquals("""lans ["192.168.77.0/24","10.0.0.0/8"]""", choose("{}", nas, true))
        // 记的是全部或整台设备时换成逐个列出；这里看不到的留着。
        assertEquals("""lans []""", choose("""{"lans":["*"]}""", pc, false))
        assertEquals("""lans ["192.168.77.0/24","10.0.0.0/8","172.16.0.0/12"]""", choose("""{"lans":["01","172.16.0.0/12"]}""", nas, true))
        assertEquals("skip" to """["r1","r2"]""", managed.choose(prefs(), managed.lans[0], false).let { it.first to it.second.toString() })
        assertEquals("""[]""", managed.choose(prefs("""{"skip":["仓库"]}"""), managed.lans[1], true).second.toString())
    }

    @Test
    fun `重新连接后计数归零，速率不能变成负的`() {
        val m = Meter()
        fun at(n: Long, t: Long) = m.read(listOf(free.devices[0].let { it.copy(link = it.link!!.copy(sent = n, received = 2 * n)) }), t)["01"]!!
        assertEquals(Rate(), at(1000, 5000))
        assertEquals(Rate(500.0, 1000.0), at(1500, 6000))
        assertEquals(Rate(), at(10, 7000))
    }
}
