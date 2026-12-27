package io.github.neetnxo.wwg

import androidx.annotation.Keep

/** Rust 写的节点，见 crates/wwg-android。 */
object Core {
    init {
        System.loadLibrary("wwg")
    }

    /**
     * 运行节点，直到它停下才返回：失败的原因，正常停下时是空的。
     *
     * [dir] 是状态目录，本地命令接口的套接字也在里面，见 [Node]。
     */
    @JvmStatic
    external fun run(host: Host, dir: String, name: String, os: String): String

    /** 底层网络变了。 */
    @JvmStatic
    external fun changed()

    @JvmStatic
    external fun stop()
}

/** 节点要系统做的事。会在节点自己的线程上调用。几个地址之间用换行隔开。 */
@Keep
interface Host {
    /** 让这个套接字绕开隧道。 */
    fun protect(fd: Int): Boolean

    /** 按 [plan]（JSON）建立网卡，返回交给节点的描述符；系统不准时为 -1。 */
    fun establish(plan: String): Int

    /** 用原来的网络解析域名。 */
    fun resolve(host: String): String

    /** 原来的网络用的 DNS 服务器。 */
    fun dns(): String
}
