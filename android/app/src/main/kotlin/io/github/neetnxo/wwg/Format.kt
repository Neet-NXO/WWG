package io.github.neetnxo.wwg

import java.util.Locale

// 数字的写法与网页控制台相同，见 web/src/lib/format.ts。

const val NONE = "—"

private fun sig(v: Double) = String.format(
    Locale.ROOT,
    when {
        v >= 100 -> "%.0f"
        v >= 10 -> "%.1f"
        else -> "%.2f"
    },
    v,
)

/** 速率，拆成数字和单位。[bytes] 是每秒字节数。 */
fun rateParts(bytes: Double): Pair<String, String> {
    val b = bytes * 8
    return when {
        b < 1 -> "0" to "bps"
        b < 1e3 -> String.format(Locale.ROOT, "%.0f", b) to "bps"
        // 边界按四舍五入后的值取，免得出现 1000 kbps。
        b < 999.5e3 -> sig(b / 1e3) to "kbps"
        b < 999.5e6 -> sig(b / 1e6) to "Mbps"
        else -> sig(b / 1e9) to "Gbps"
    }
}

fun rate(bytes: Double) = rateParts(bytes).let { "${it.first} ${it.second}" }

fun ms(v: Double) = String.format(Locale.ROOT, if (v >= 100) "%.0f ms" else "%.1f ms", v)

/** 百分比。很小但不是零的写成“<0.01%”，不能显示成 0。 */
fun pct(v: Double?) = when {
    v == null -> NONE
    v == 0.0 -> "0%"
    v < 0.01 -> "<0.01%"
    v < 1 -> String.format(Locale.ROOT, "%.2f%%", v)
    v < 10 -> String.format(Locale.ROOT, "%.1f%%", v)
    else -> String.format(Locale.ROOT, "%.0f%%", v)
}
