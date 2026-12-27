package io.github.neetnxo.wwg

import java.io.ByteArrayInputStream
import java.util.zip.ZipInputStream
import org.junit.Assert.assertEquals
import org.junit.Test

class DebugTest {
    private fun read(zip: ByteArray) = ZipInputStream(ByteArrayInputStream(zip)).use { z ->
        generateSequence { z.nextEntry }.associate { it.name to String(z.readBytes()) }
    }

    @Test
    fun `加上手机这边的，节点给的原样保留`() {
        val node = pack(ByteArray(0), mapOf("status.json" to "{}".toByteArray(), "wwg.log" to ByteArray(0)))
        assertEquals(mapOf("status.json" to "{}", "wwg.log" to "", "android.txt" to "机型"), read(pack(node, mapOf("android.txt" to "机型".toByteArray()))))
    }
}
