package io.github.neetnxo.wwg

import android.content.Context

/** 节点的状态里需要区别对待的几种，与 crates/wwg-node/src/client.rs 一致。 */
const val NOT_JOINED = "未加入网络"
private const val DENIED = "加入被拒绝："
private const val REMOVED = "已被移出网络："

/** 正在等控制器答复或管理员批准，还没有结果。 */
val Status.joining get() = !joined && state != NOT_JOINED && !refused
val Status.refused get() = !joined && (state.startsWith(DENIED) || state.startsWith(REMOVED))

/** 节点只写简体中文，这里换成界面的语言。没有收录的原样显示。 */
fun Context.say(s: String): String {
    whole[s]?.let { return getString(it) }
    val (head, id) = heads.firstOrNull { s.startsWith(it.first) } ?: return s
    return getString(id, say(s.removePrefix(head).removeSuffix("，稍后自动再试")))
}

internal val heads = listOf(
    DENIED to R.string.s_denied,
    REMOVED to R.string.s_removed,
    "还不能加入：" to R.string.s_later,
)
internal val whole = mapOf(
    NOT_JOINED to R.string.s_none,
    "正在连接控制器" to R.string.s_connecting,
    "正在联系控制器" to R.string.s_contacting,
    "已连接" to R.string.s_connected,
    "等待控制器答复" to R.string.s_waiting,
    "与控制器断开，正在重连" to R.string.s_lost,
    "控制器没有回应，正在重试。请检查网络，并核对本机时间：相差一天以上时控制器不会答复" to R.string.s_silent,
    "等待管理员批准" to R.string.s_pending,
    "成员表已过期，正在等待控制器" to R.string.s_stale,
    "加入码已作废" to R.string.r_code_void,
    "加入码已过期" to R.string.r_code_expired,
    "这张加入码是一次性的，已经用过" to R.string.r_code_used,
    "这张加入码的可用次数已经用完" to R.string.r_code_used,
    "加入码不完整或有错字，请重新复制" to R.string.r_code_torn,
    "加入码的格式较新，请升级本程序" to R.string.r_code_new,
    "加入码的版本不受支持，请升级本程序" to R.string.r_code_new,
    "已被管理员移出网络" to R.string.r_kicked,
    "本机已不在网络中" to R.string.r_gone,
    "身份核对失败：公钥与编号不符，或签名不正确" to R.string.r_unproven,
    "控制器暂时不能接纳新设备" to R.string.r_full,
    "同时用这张加入码加入的设备太多，正在排队" to R.string.r_queue,
    "现在不能与它通信" to R.string.r_no_path,
    "还没有连上对方，正在连接，请稍后再试" to R.string.r_dialing,
    "正在测试这个成员" to R.string.r_testing,
    "正在收集诊断资料，请等它完成" to R.string.r_gathering,
)
