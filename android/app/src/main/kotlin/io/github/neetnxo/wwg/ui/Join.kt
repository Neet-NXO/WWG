package io.github.neetnxo.wwg.ui

import android.Manifest
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts.RequestPermission
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import io.github.neetnxo.wwg.R
import io.github.neetnxo.wwg.Store
import io.github.neetnxo.wwg.Tunnel
import io.github.neetnxo.wwg.joinCode
import io.github.neetnxo.wwg.joining
import io.github.neetnxo.wwg.refused
import io.github.neetnxo.wwg.say
import kotlinx.coroutines.flow.MutableStateFlow

@Composable
fun JoinPage(store: Store, shared: MutableStateFlow<String>) {
    val c = LocalContext.current
    val status by store.status.collectAsStateWithLifecycle()
    val on by Tunnel.running.collectAsStateWithLifecycle()
    val given by shared.collectAsStateWithLifecycle()
    var code by rememberSaveable { mutableStateOf("") }
    var name by rememberSaveable { mutableStateOf(Tunnel.phone(c)) }
    LaunchedEffect(given) {
        if (given.isNotEmpty()) {
            code = given
            shared.value = ""
        }
    }
    // 没有加入成，就不要让服务空转。
    LaunchedEffect(status) {
        val s = status ?: return@LaunchedEffect
        if (s.refused) {
            store.said.value = c.say(s.state)
            Tunnel.stop(c)
        }
    }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 20.dp, vertical = 24.dp)) {
        Image(painterResource(R.drawable.logo), null, Modifier.size(56.dp))
        Text(stringResource(R.string.join_title), Modifier.padding(top = 20.dp), ink.ink, style = Type.state)
        if (on && status?.refused != true) {
            val s = status
            Text(if (s == null || !s.joining) stringResource(R.string.starting) else c.say(s.state), Modifier.padding(top = 8.dp), ink.dim, style = Type.body)
            Spacer(Modifier.height(28.dp))
            Big(stringResource(R.string.cancel), solid = false) { store.leave() }
            return@Column
        }
        Text(stringResource(R.string.join_where), Modifier.padding(top = 8.dp), ink.dim, style = Type.body)

        val join = permitted(store) { store.join(code, name.trim()) }
        // 开关的通知让用户随时能关掉；不准也不影响使用。
        val notify = rememberLauncherForActivityResult(RequestPermission()) { join() }
        val scan = rememberLauncherForActivityResult(ScanContract()) { r -> r.contents?.let { code = joinCode(it) } }

        Entry(code, { code = it }, stringResource(R.string.join_code), Modifier.padding(top = 24.dp), mono = true)
        Row(Modifier.padding(top = 10.dp), Arrangement.spacedBy(10.dp)) {
            Big(stringResource(R.string.join_scan), Modifier.weight(1f), solid = false) {
                scan.launch(ScanOptions().setDesiredBarcodeFormats(ScanOptions.QR_CODE).setPrompt("").setBeepEnabled(false).setOrientationLocked(false))
            }
            Big(stringResource(R.string.join_paste), Modifier.weight(1f), solid = false) { code = joinCode(c.pasted()) }
        }
        Entry(name, { name = it }, stringResource(R.string.join_name), Modifier.padding(top = 16.dp), hint = stringResource(R.string.join_name_hint))
        Spacer(Modifier.height(20.dp))
        val wrong = stringResource(R.string.join_not_code)
        Big(stringResource(R.string.join_go), enabled = code.isNotBlank() && Tunnel.plain(name)) {
            when {
                !joinCode(code).startsWith("wwg", ignoreCase = true) -> store.said.value = wrong
                Build.VERSION.SDK_INT >= 33 -> notify.launch(Manifest.permission.POST_NOTIFICATIONS)
                else -> join()
            }
        }
    }
}

@Composable
fun Entry(value: String, change: (String) -> Unit, label: String, modifier: Modifier = Modifier, hint: String = "", mono: Boolean = false) =
    OutlinedTextField(
        value,
        change,
        modifier.fillMaxWidth(),
        label = { Text(label) },
        supportingText = if (hint.isEmpty()) null else ({ Text(hint, color = ink.dim) }),
        textStyle = if (mono) Type.mono else Type.body,
        singleLine = !mono,
        maxLines = if (mono) 4 else 1,
        // 加入码不是词句，不要让输入法联想、改写或记住。
        keyboardOptions = if (mono) KeyboardOptions(autoCorrectEnabled = false, keyboardType = KeyboardType.Password) else KeyboardOptions.Default,
        shape = RoundedCornerShape(14.dp),
        colors = OutlinedTextFieldDefaults.colors(
            focusedContainerColor = ink.sheet, unfocusedContainerColor = ink.sheet, focusedBorderColor = ink.ink, unfocusedBorderColor = ink.line,
            focusedLabelColor = ink.ink, unfocusedLabelColor = ink.dim, cursorColor = ink.ink,
        ),
    )
