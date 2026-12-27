package io.github.neetnxo.wwg.ui

import androidx.annotation.DrawableRes
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.neetnxo.wwg.R

/** 与网页控制台（web/src/styles.css）相同的颜色：橙是发出，蓝是收到，紫是线上丢包，青是纠错后，其余只有黑白灰。 */
@Immutable
class Ink(
    val page: Color,
    val sheet: Color,
    /** 从底部升起的一页。深色时页面是纯黑，它要亮一点才分得开。 */
    val drawer: Color,
    val ink: Color,
    val dim: Color,
    val line: Color,
    val strong: Color,
    val tx: Color,
    val rx: Color,
    val raw: Color,
    val fixed: Color,
    val good: Color,
    val bad: Color,
)

private val day = Ink(
    page = Color(0xffe8edf1), sheet = Color.White, drawer = Color(0xffe8edf1), ink = Color(0xff14293a), dim = Color(0xff536878),
    line = Color(0xffdbe2e8), strong = Color(0xff93a4b1), tx = Color(0xfff47230), rx = Color(0xff257de0),
    raw = Color(0xff6a4ce2), fixed = Color(0xff00b894), good = Color(0xff0a8a1d), bad = Color(0xffdc3c3d),
)
private val night = Ink(
    page = Color.Black, sheet = Color(0xff141414), drawer = Color(0xff141414), ink = Color(0xfff2f2f2), dim = Color(0xffa3a3a3),
    line = Color(0xff262626), strong = Color(0xff525252), tx = Color(0xffee6d2b), rx = Color(0xff338ced),
    raw = Color(0xff9887ef), fixed = Color(0xff00a9b8), good = Color(0xff22b83a), bad = Color(0xffea5455),
)
val LocalInk = staticCompositionLocalOf { day }
val ink @Composable get() = LocalInk.current

object Type {
    val state = TextStyle(fontSize = 34.sp, lineHeight = 40.sp, fontWeight = FontWeight.SemiBold, letterSpacing = (-0.5).sp)
    val title = TextStyle(fontSize = 22.sp, lineHeight = 28.sp, fontWeight = FontWeight.SemiBold)
    val body = TextStyle(fontSize = 16.sp, lineHeight = 22.sp)
    val strong = TextStyle(fontSize = 16.sp, lineHeight = 22.sp, fontWeight = FontWeight.Medium)
    val small = TextStyle(fontSize = 13.sp, lineHeight = 18.sp)

    /** 等宽数字，每秒变化时不会左右跳。 */
    val figure = TextStyle(fontSize = 30.sp, lineHeight = 34.sp, fontWeight = FontWeight.Medium, letterSpacing = (-0.5).sp, fontFeatureSettings = "tnum")
    val number = TextStyle(fontSize = 14.sp, lineHeight = 20.sp, fontFeatureSettings = "tnum")
    val mono = TextStyle(fontSize = 13.sp, lineHeight = 18.sp, fontFamily = FontFamily.Monospace)
}

@Composable
fun Look(content: @Composable () -> Unit) {
    val dark = isSystemInDarkTheme()
    val c = if (dark) night else day
    val base = if (dark) darkColorScheme() else lightColorScheme()
    MaterialTheme(
        colorScheme = base.copy(
            primary = c.ink, onPrimary = c.sheet, surface = c.sheet, onSurface = c.ink, onSurfaceVariant = c.dim,
            background = c.page, onBackground = c.ink, outline = c.strong, outlineVariant = c.line,
            surfaceContainerLow = c.sheet, surfaceContainerHigh = c.sheet, surfaceContainerHighest = c.line, error = c.bad,
        ),
    ) {
        CompositionLocalProvider(LocalInk provides c, content = content)
    }
}

@Composable
fun Glyph(@DrawableRes id: Int, modifier: Modifier = Modifier, tint: Color = ink.dim, label: String? = null) =
    Icon(painterResource(id), label, modifier.size(22.dp), tint)

/** 一块内容，里面是一行一行的 [Line]。 */
@Composable
fun Block(modifier: Modifier = Modifier, content: @Composable ColumnScope.() -> Unit) {
    val shape = RoundedCornerShape(14.dp)
    Column(modifier.fillMaxWidth().clip(shape).background(ink.sheet).border(BorderStroke(1.dp, ink.line), shape), content = content)
}

@Composable
fun Rule() = HorizontalDivider(Modifier.padding(start = 16.dp), color = ink.line)

@Composable
fun Line(title: String, modifier: Modifier = Modifier, hint: String = "", warn: Boolean = false, end: @Composable RowScope.() -> Unit = {}) {
    Row(
        modifier.fillMaxWidth().heightIn(min = 56.dp).padding(horizontal = 16.dp, vertical = 10.dp),
        Arrangement.spacedBy(12.dp),
        Alignment.CenterVertically,
    ) {
        Column(Modifier.weight(1f)) {
            Text(title, style = Type.body, color = ink.ink)
            if (hint.isNotEmpty()) Text(hint, style = Type.small, color = if (warn) ink.bad else ink.dim)
        }
        end()
    }
}

/** 点开后有更多内容的一行。 */
@Composable
fun Door(title: String, value: String = "", hint: String = "", warn: Boolean = false, enabled: Boolean = true, open: () -> Unit) =
    Line(title, Modifier.clickable(enabled = enabled, role = Role.Button, onClick = open), hint, warn) {
        if (value.isNotEmpty()) {
            Text(value, Modifier.widthIn(max = 200.dp), ink.dim, style = Type.body, textAlign = TextAlign.End, maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
        if (enabled) Glyph(R.drawable.more, Modifier.size(16.dp))
    }

@Composable
fun Toggle(title: String, on: Boolean, hint: String = "", enabled: Boolean = true, change: (Boolean) -> Unit) =
    Line(title, Modifier.toggleable(on, enabled, Role.Switch, onValueChange = change), hint) {
        Switch(
            on,
            null,
            enabled = enabled,
            colors = SwitchDefaults.colors(
                checkedThumbColor = ink.sheet, checkedTrackColor = ink.ink, uncheckedThumbColor = ink.strong,
                uncheckedTrackColor = Color.Transparent, uncheckedBorderColor = ink.strong,
            ),
        )
    }

@Composable
fun Choice(title: String, on: Boolean, hint: String = "", warn: Boolean = false, choose: () -> Unit) =
    Line(title, Modifier.selectable(on, role = Role.RadioButton, onClick = choose), hint, warn) {
        if (on) Glyph(R.drawable.check, tint = ink.ink)
    }

/** 名称和数值对着排的一行，用在详情里。 */
@Composable
fun Fact(name: String, value: String, color: Color? = null, style: TextStyle = Type.number) =
    Row(Modifier.fillMaxWidth().padding(vertical = 6.dp), Arrangement.spacedBy(16.dp)) {
        Row(Modifier.weight(1f), Arrangement.spacedBy(8.dp), Alignment.CenterVertically) {
            if (color != null) Box(Modifier.size(8.dp).background(color, RoundedCornerShape(2.dp)))
            Text(name, style = Type.small, color = ink.dim)
        }
        Text(value, style = style, color = ink.ink, textAlign = TextAlign.End)
    }

@Composable
fun Big(text: String, modifier: Modifier = Modifier, solid: Boolean = true, enabled: Boolean = true, color: Color = ink.ink, act: () -> Unit) {
    val shape = RoundedCornerShape(14.dp)
    val fill = when {
        !enabled -> ink.line
        solid -> color
        else -> Color.Transparent
    }
    Box(
        modifier.fillMaxWidth().heightIn(min = 54.dp).clip(shape).background(fill)
            .then(if (solid || !enabled) Modifier else Modifier.border(1.dp, ink.strong, shape))
            .clickable(enabled = enabled, role = Role.Button, onClick = act).padding(horizontal = 20.dp, vertical = 14.dp),
        Alignment.Center,
    ) {
        Text(text, style = Type.strong, color = if (!enabled) ink.dim else if (solid) ink.sheet else color)
    }
}

/** 从底部升起的一页。 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun Drawer(title: String, close: () -> Unit, note: String = "", content: @Composable ColumnScope.() -> Unit) =
    ModalBottomSheet(close, sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true), containerColor = ink.drawer, contentColor = ink.ink) {
        Column(Modifier.verticalScroll(rememberScrollState()).padding(start = 16.dp, end = 16.dp, bottom = 20.dp)) {
            Text(title, Modifier.padding(horizontal = 4.dp), style = Type.title)
            if (note.isNotEmpty()) Text(note, Modifier.padding(start = 4.dp, end = 4.dp, top = 4.dp), ink.dim, style = Type.small)
            Column(Modifier.padding(top = 14.dp), Arrangement.spacedBy(12.dp), content = content)
        }
    }
