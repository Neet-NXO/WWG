package io.github.neetnxo.wwg

import android.app.ActivityManager
import android.app.ApplicationExitInfo
import android.content.Context
import android.os.Build
import android.os.PowerManager
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.time.Instant
import java.util.zip.ZipEntry
import java.util.zip.ZipInputStream
import java.util.zip.ZipOutputStream

/** 节点打包的诊断资料，再加上只有应用知道的。节点没有运行时 [from] 为空。 */
fun pack(from: ByteArray, more: Map<String, ByteArray>): ByteArray {
    val out = ByteArrayOutputStream()
    ZipOutputStream(out).use { to ->
        ZipInputStream(ByteArrayInputStream(from)).use { z ->
            generateSequence { z.nextEntry }.forEach {
                to.putNextEntry(ZipEntry(it.name))
                z.copyTo(to)
            }
        }
        for ((name, bytes) in more) {
            to.putNextEntry(ZipEntry(name))
            to.write(bytes)
        }
    }
    return out.toByteArray()
}

/** 机型、系统、前几次退出的原因和崩溃记录。里面没有地址。 */
fun phone(c: Context): Map<String, ByteArray> {
    val files = mutableMapOf<String, ByteArray>()
    val power = c.getSystemService(PowerManager::class.java)
    val text = buildString {
        appendLine("WWG ${BuildConfig.VERSION_NAME}")
        appendLine("${Build.MANUFACTURER} ${Build.MODEL}，安卓 ${Build.VERSION.RELEASE}（API ${Build.VERSION.SDK_INT}），安全补丁 ${Build.VERSION.SECURITY_PATCH}")
        appendLine("处理器 ${Build.SUPPORTED_ABIS.joinToString()}，内核 ${System.getProperty("os.version")}")
        appendLine("省电模式：${yes(power.isPowerSaveMode)}；不受电池优化限制：${yes(power.isIgnoringBatteryOptimizations(c.packageName))}")
        if (Build.VERSION.SDK_INT >= 30) {
            appendLine("\n## 前几次退出")
            c.getSystemService(ActivityManager::class.java).getHistoricalProcessExitReasons(null, 0, 8).forEachIndexed { i, e ->
                appendLine("${Instant.ofEpochMilli(e.timestamp)} 原因 ${e.reason}，状态 ${e.status}，内存 ${e.rss / 1024} MB，${e.description.orEmpty()}")
                // 没有响应时是文字，原生代码崩溃时是系统的 tombstone 格式。
                val kind = if (e.reason == ApplicationExitInfo.REASON_CRASH_NATIVE) "pb" else "txt"
                runCatching { e.traceInputStream?.use { it.readBytes() } }.getOrNull()?.let { files["exit-$i.$kind"] = it.copyOf(minOf(it.size, TRACE)) }
            }
        }
        appendLine("\n## 崩溃记录")
        // 应用只看得到自己的。
        append(runCatching { ProcessBuilder("logcat", "-d", "-b", "crash", "-t", "300").redirectErrorStream(true).start().inputStream.reader().readText() }.getOrElse { "$it" })
    }
    files["android.txt"] = text.toByteArray()
    return files
}

private fun yes(b: Boolean) = if (b) "是" else "否"

/** 每份退出时的记录最多留这么多字节。 */
private const val TRACE = 512 shl 10
