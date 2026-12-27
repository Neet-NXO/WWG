package io.github.neetnxo.wwg

import android.annotation.SuppressLint
import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService

/** 通知栏里的快捷开关。 */
class SwitchTile : TileService() {
    override fun onStartListening() {
        val t = qsTile ?: return
        t.state = if (Tunnel.running.value) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        t.updateTile()
    }

    override fun onClick() = when {
        Tunnel.running.value -> Tunnel.stop(this)
        VpnService.prepare(this) == null && Tunnel.state(this).resolve("network.json").exists() -> Tunnel.start(this)
        else -> show()
    }

    /** 还没有加入网络，或者没有许可：要到界面里办。 */
    @SuppressLint("StartActivityAndCollapseDeprecated")
    private fun show() {
        val to = Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        if (Build.VERSION.SDK_INT >= 34) {
            startActivityAndCollapse(PendingIntent.getActivity(this, 2, to, PendingIntent.FLAG_IMMUTABLE))
        } else {
            @Suppress("DEPRECATION") startActivityAndCollapse(to)
        }
    }

    companion object {
        fun at(c: Context) = ComponentName(c, SwitchTile::class.java)
    }
}
