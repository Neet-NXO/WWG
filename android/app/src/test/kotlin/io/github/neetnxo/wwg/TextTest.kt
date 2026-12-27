package io.github.neetnxo.wwg

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class TextTest {
    /** 节点改了说法而这里没有跟着改，界面上就会突然冒出中文。 */
    @Test
    fun `译文的原文都还在节点的代码里`() {
        val code = File("../../crates").walk().filter { it.extension == "rs" }.joinToString("\n") { it.readText() }
        val missing = (heads.map { it.first } + whole.keys).filterNot { "\"$it" in code }
        assertTrue("节点里已经没有：$missing", missing.isEmpty())
    }

    /** 每种语言一个文件，条目要一样多，带的参数也要一样。 */
    @Test
    fun `各种语言的文字齐全`() {
        fun read(dir: String): Map<String, List<String>> {
            val all = Regex("""<string name="(\w+)">([^<]*)</string>""").findAll(File("src/main/res/$dir/strings.xml").readText())
            return all.associate { it.groupValues[1] to Regex("""%\d\$[sd]""").findAll(it.groupValues[2]).map { p -> p.value }.sorted().toList() }
        }
        val base = read("values")
        assertTrue(base.size > 100)
        for (dir in listOf("values-b+zh+Hans", "values-b+zh+Hant", "values-ja")) assertEquals(dir, base, read(dir))
    }

    @Test
    fun `从一段文字里取出加入码`() {
        assertEquals("wwg1-abc-def", joinCode("请运行：wwg join wwg1-abc-def --name x"))
        assertEquals("WWG1-ABC234", joinCode(" WWG1-ABC234\n"))
        assertEquals("hello", joinCode(" hello "))
    }

    @Test
    fun `数字的写法`() {
        assertEquals(listOf("0 bps", "800 bps", "12.0 kbps", "1.00 Mbps", "95.6 Mbps", "1.20 Gbps"), listOf(0.0, 100.0, 1500.0, 124_990.0, 11.95e6, 150e6).map(::rate))
        assertEquals(listOf("—", "0%", "<0.01%", "0.25%", "2.9%", "35%"), listOf(null, 0.0, 0.004, 0.25, 2.91, 35.2).map(::pct))
        assertEquals(listOf("21.5 ms", "146 ms"), listOf(21.5, 146.2).map(::ms))
    }

    @Test
    fun `全是中文的名字不能用`() {
        assertEquals(listOf(true, false), listOf("NXO 的手机", "我的手机").map(Tunnel::plain))
    }
}
