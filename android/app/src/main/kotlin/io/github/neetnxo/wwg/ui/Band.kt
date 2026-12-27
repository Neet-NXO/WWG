package io.github.neetnxo.wwg.ui

import androidx.compose.foundation.Canvas
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Path
import io.github.neetnxo.wwg.Rate
import io.github.neetnxo.wwg.Store

/** 低于这个速率就不再把图放大，免得几个探测包也画成大山。每秒字节数。 */
private const val FLOOR = 32e3

/**
 * 最近一分钟的流量，与标志是同一个样子：中线以上橙色是发出，以下蓝色是收到，两边用同一个比例。
 *
 * 每收到一次状态才重画，没有动画，亮着屏幕也不费电。
 */
@Composable
fun Band(trace: List<Rate>, modifier: Modifier = Modifier) {
    val (tx, rx, idle) = Triple(ink.tx, ink.rx, ink.line)
    Canvas(modifier) {
        val (mid, gap, thin) = Triple(size.height / 2, 1.5f * density, 2f * density)
        val room = mid - gap - thin
        val top = maxOf(FLOOR, trace.maxOfOrNull { maxOf(it.sent, it.received) } ?: 0.0)
        val step = size.width / (Store.TRACE - 1)
        val left = size.width - step * (trace.size - 1).coerceAtLeast(0)

        fun shape(up: Boolean, of: (Rate) -> Double) = Path().apply {
            val sign = if (up) -1 else 1
            val base = mid + sign * gap
            fun y(r: Rate) = base + sign * (thin + (of(r) / top).toFloat() * room)
            moveTo(left, base)
            trace.forEachIndexed { i, r ->
                val x = left + i * step
                if (i == 0) {
                    lineTo(x, y(r))
                } else {
                    val was = y(trace[i - 1])
                    cubicTo(x - step / 2, was, x - step / 2, y(r), x, y(r))
                }
            }
            lineTo(size.width, base)
            close()
        }
        // 还没有数据的一段只画两条细线。
        for (y in listOf(mid - gap - thin, mid + gap)) {
            drawRect(idle, topLeft = Offset(0f, y), size = Size(if (trace.size > 1) left else size.width, thin))
        }
        if (trace.size > 1) {
            drawPath(shape(true, Rate::sent), tx)
            drawPath(shape(false, Rate::received), rx)
        }
    }
}
