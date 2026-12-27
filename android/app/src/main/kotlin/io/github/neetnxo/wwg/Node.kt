package io.github.neetnxo.wwg

import android.net.LocalSocket
import android.net.LocalSocketAddress
import java.io.File
import java.io.IOException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.runInterruptible
import kotlinx.coroutines.withContext
import org.json.JSONObject

/** 节点拒绝了请求，[message] 是它给出的原因（简体中文）。 */
class Refused(message: String) : Exception(message)

/** 节点的本地命令接口，与电脑上的 `wwg` 命令用的相同：一行请求，一行或几行应答。 */
class Node(private val socket: File) {
    /** 发一个请求，逐行交出中间的应答，返回最后一行。节点没有在运行时抛出 [IOException]。 */
    suspend fun call(req: JSONObject, each: suspend (JSONObject) -> Unit = {}): JSONObject = withContext(Dispatchers.IO) {
        LocalSocket().use { s ->
            runInterruptible { s.connect(LocalSocketAddress(socket.path, LocalSocketAddress.Namespace.FILESYSTEM)) }
            s.outputStream.write("$req\n".toByteArray())
            val lines = s.inputStream.bufferedReader()
            while (true) {
                val v = JSONObject(runInterruptible { lines.readLine() } ?: throw IOException("closed"))
                if (v.optBoolean("end")) {
                    if (v.has("error")) throw Refused(v.getString("error"))
                    return@withContext v
                }
                each(v)
            }
            @Suppress("UNREACHABLE_CODE") error("")
        }
    }

    suspend fun call(cmd: String, vararg args: Pair<String, Any>): JSONObject =
        call(JSONObject().put("cmd", cmd).apply { args.forEach { put(it.first, it.second) } })

    /** 刚启动时节点还没有准备好，等它最多 [seconds] 秒。 */
    suspend fun ready(seconds: Int = 15) {
        repeat(seconds * 10) {
            try {
                call("prefs")
                return
            } catch (_: IOException) {
                delay(100)
            }
        }
        throw IOException("not ready")
    }
}
