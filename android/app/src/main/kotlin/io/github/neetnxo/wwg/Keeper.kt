package io.github.neetnxo.wwg

import android.app.Service
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.util.Log

/**
 * 应用被系统强杀或者崩溃以后，把隧道重新拉起来。平时什么都不做。
 *
 * 系统本来会重启 [Tunnel]，但它的 VPN 模块发现网卡没了就去解绑；这一步抢在进程善后之前时，
 * [Tunnel] 就不再算是这个进程的服务，也就没有人重启它。这个服务与 VPN 无关，总会被重启。
 */
class Keeper : Service() {
    override fun onBind(intent: Intent?) = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // 只有系统重启它时才没有 intent。
        if (intent == null && Tunnel.wanted(this) && VpnService.prepare(this) == null) {
            try {
                Tunnel.start(this)
            } catch (e: IllegalStateException) {
                Log.w("wwg", "系统不准从后台恢复隧道", e)
            }
        }
        return START_STICKY
    }

    companion object {
        fun start(c: Context) {
            c.startService(Intent(c, Keeper::class.java))
        }
        fun stop(c: Context) {
            c.stopService(Intent(c, Keeper::class.java))
        }
    }
}
