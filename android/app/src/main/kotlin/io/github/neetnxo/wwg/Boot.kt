package io.github.neetnxo.wwg

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService

/** 开机和更新之后，恢复到原来的开关状态。 */
class Boot : BroadcastReceiver() {
    override fun onReceive(c: Context, intent: Intent) {
        val ours = intent.action == Intent.ACTION_BOOT_COMPLETED || intent.action == Intent.ACTION_MY_PACKAGE_REPLACED
        if (ours && Tunnel.wanted(c) && VpnService.prepare(c) == null) Tunnel.start(c)
    }
}
