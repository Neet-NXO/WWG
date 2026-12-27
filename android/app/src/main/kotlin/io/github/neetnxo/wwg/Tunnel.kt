package io.github.neetnxo.wwg

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.service.quicksettings.TileService
import android.system.OsConstants
import android.util.Log
import androidx.core.content.edit
import java.net.Inet6Address
import java.net.InetAddress
import java.net.UnknownHostException
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import org.json.JSONArray
import org.json.JSONObject

/** 在后台运行节点。没有流量、也没有人看界面时，这里什么都不做。 */
class Tunnel : VpnService(), Host {
    private var worker: Thread? = null
    private val main = Handler(Looper.getMainLooper())
    private val connectivity by lazy { getSystemService(ConnectivityManager::class.java) }

    /** 隧道下面的那个网络，和它的配置。 */
    @Volatile
    private var under: Network? = null

    @Volatile
    private var link: LinkProperties? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == STOP) {
            wanted(this, false)
            Core.stop()
            if (worker == null) finish()
            return START_NOT_STICKY
        }
        try {
            show()
        } catch (e: IllegalStateException) {
            // 许可已经收回，系统不准这种前台服务。
            Log.w("wwg", "不能在前台运行", e)
            finish()
            return START_NOT_STICKY
        }
        if (worker == null) start()
        return START_STICKY
    }

    private fun start() {
        wanted(this, true)
        problem.value = ""
        running.value = true
        Keeper.start(this)
        TileService.requestListeningState(this, SwitchTile.at(this))
        watch()
        worker = Thread({
            val why = try {
                Core.run(this, state(this).path, phone(this), "Android ${Build.VERSION.RELEASE}")
            } catch (e: RuntimeException) {
                Log.e("wwg", "节点异常退出", e)
                e.message ?: e.toString()
            }
            main.post {
                worker = null
                problem.value = why
                finish()
            }
        }, "wwg").apply { start() }
    }

    private fun finish() {
        connectivity.runCatching { unregisterNetworkCallback(changes) }
        running.value = false
        TileService.requestListeningState(this, SwitchTile.at(this))
        Keeper.stop(this)
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onDestroy() {
        connectivity.runCatching { unregisterNetworkCallback(changes) }
        Core.stop()
        worker?.join(3000)
        running.value = false
        super.onDestroy()
    }

    /** 用户换用了别的 VPN 应用，或者收回了许可。 */
    override fun onRevoke() {
        wanted(this, false)
        Core.stop()
    }

    // ---- 节点要的 ----

    override fun establish(plan: String): Int {
        val p = JSONObject(plan)
        val b = Builder().setSession(getString(R.string.app_name)).setMtu(p.getInt("mtu")).setConfigureIntent(open(this))
        fun split(s: String) = InetAddress.getByName(s.substringBefore('/')) to s.substringAfter('/').toInt()
        p.getJSONArray("addrs").strings().map(::split).forEach { b.addAddress(it.first, it.second) }
        p.getJSONArray("routes").strings().map(::split).forEach { b.addRoute(it.first, it.second) }
        p.getJSONArray("dns").strings().forEach { b.addDnsServer(it) }
        p.getJSONArray("search").strings().forEach { b.addSearchDomain(it) }
        // 没有列出的网段照旧走原来的网络；不写的话，系统会把没有地址的一族整个挡住。
        if (p.getBoolean("v4")) b.allowFamily(OsConstants.AF_INET)
        if (p.getBoolean("v6")) b.allowFamily(OsConstants.AF_INET6)
        // 是否按流量计费，跟着底层网络走。
        if (Build.VERSION.SDK_INT >= 29) b.setMetered(false)
        return b.establish()?.detachFd() ?: -1
    }

    override fun resolve(host: String): String = try {
        (under?.getAllByName(host) ?: InetAddress.getAllByName(host)).joinToString("\n") { it.hostAddress.orEmpty() }
    } catch (_: UnknownHostException) {
        ""
    }

    override fun dns(): String = link?.dnsServers.orEmpty().joinToString("\n") {
        val plain = it.hostAddress.orEmpty().substringBefore('%')
        // 链路本地的地址要带上网卡编号才能用。
        if (it is Inet6Address && it.isLinkLocalAddress) "$plain%${it.scopeId}" else plain
    }

    // ---- 底层网络 ----

    private fun watch() {
        val want = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_RESTRICTED)
            .build()
        // 默认网络就是 VPN 自己，所以要问除它以外最好的。旧版本没有专门的办法，“请求”一个网络得到的也是最好的那个。
        if (Build.VERSION.SDK_INT >= 31) {
            connectivity.registerBestMatchingNetworkCallback(want, changes, main)
        } else {
            connectivity.requestNetwork(want, changes, main)
        }
    }

    private val changes = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) = moved(network, connectivity.getLinkProperties(network))
        override fun onLinkPropertiesChanged(network: Network, now: LinkProperties) = moved(network, now)
        override fun onLost(network: Network) = moved(null, null)

        private fun moved(network: Network?, now: LinkProperties?) {
            if (network == under && now == link) return
            under = network
            link = now
            Core.changed()
        }
    }

    // ---- 通知 ----

    private fun show() {
        val manager = getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(NotificationChannel(CHANNEL, getString(R.string.channel), NotificationManager.IMPORTANCE_LOW))
        val stop = PendingIntent.getService(this, 1, Intent(this, Tunnel::class.java).setAction(STOP), PendingIntent.FLAG_IMMUTABLE)
        val n = Notification.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.mark)
            .setContentTitle(getString(R.string.running))
            .setContentIntent(open(this))
            .setOngoing(true)
            .addAction(Notification.Action.Builder(null, getString(R.string.turn_off), stop).build())
            .build()
        if (Build.VERSION.SDK_INT >= 34) startForeground(1, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED) else startForeground(1, n)
    }

    companion object {
        private const val CHANNEL = "tunnel"
        private const val STOP = "io.github.neetnxo.wwg.STOP"

        val running = MutableStateFlow(false)

        /** 上次停下的原因；正常停下时是空的。 */
        val problem = MutableStateFlow("")

        fun state(c: Context) = c.noBackupFilesDir.resolve("node")
        fun node(c: Context) = Node(state(c).resolve("sock"))

        /** 默认的设备名：系统里起的名字；它会成为域名的一部分，没有英文字母和数字时用型号。 */
        fun phone(c: Context): String = Settings.Global.getString(c.contentResolver, Settings.Global.DEVICE_NAME)?.takeIf(::plain) ?: Build.MODEL
        fun plain(name: String) = name.any { it in 'a'..'z' || it in 'A'..'Z' || it in '0'..'9' }

        /** 要先得到用户的许可，见 [VpnService.prepare]。 */
        fun start(c: Context) {
            c.startForegroundService(Intent(c, Tunnel::class.java))
        }
        fun stop(c: Context) {
            c.startService(Intent(c, Tunnel::class.java).setAction(STOP))
        }

        private fun prefs(c: Context) = c.getSharedPreferences("app", Context.MODE_PRIVATE)

        /** 用户最后一次是打开还是关闭，开机时照此恢复。 */
        fun wanted(c: Context) = prefs(c).getBoolean("on", false)
        private fun wanted(c: Context, on: Boolean) = prefs(c).edit { putBoolean("on", on) }

        private fun open(c: Context): PendingIntent =
            PendingIntent.getActivity(c, 0, Intent(c, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
    }
}

fun JSONArray?.strings(): List<String> = this?.let { a -> List(a.length()) { a.getString(it) } }.orEmpty()
fun JSONArray?.objects(): List<JSONObject> = this?.let { a -> List(a.length()) { a.getJSONObject(it) } }.orEmpty()
