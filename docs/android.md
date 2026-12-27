# 安卓应用

安卓 8.0 以上可用。应用在 `android/`，界面用 Kotlin 写；组网、加密、传输与电脑版是同一套 Rust 代码，经 `crates/wwg-android` 编译成库放进应用里。

## 使用

1. 安装 apk。第一次要允许从浏览器或文件管理器安装应用。
2. 在控制台点“添加设备”，选“安卓手机”，那里有二维码和加入密钥（也就是加入码）；没有网页控制台时，在控制器上运行 `wwg ctl code`，双端直连时在监听端运行 `wwg listen`。
3. 在应用里扫码或粘贴，也可以在别的应用里选中加入码再“分享”给 WWG，然后点“加入”。系统会问一次是否准许建立 VPN。

加入以后：

- “连接”页开关隧道，选出口，选要接入哪些内网。用了出口时，域名也由出口解析；出口离线时上网会停住，不会改从本地网络出去，除非在设置里打开“出口不通时直接上网”。
- “设备”页看每台设备是直连还是中继、延迟、丢包和即时速率，可以测速。
- 通知栏的编辑页里可以加上 WWG 的快捷开关。
- 重启手机、更新应用、应用被系统强杀或崩溃之后，恢复到原来的开关状态。想让系统保证它一直开着，在系统的 VPN 设置里打开“始终开启的 VPN”；再打开“屏蔽未使用 VPN 的所有连接”，隧道断开时也不会有流量从本地网络出去。
- 状态、设置、日志、机型和崩溃记录可以从设置里打包分享，公网 IP 已换成代号，不含私钥。没有连接时也能分享，只是没有节点那部分。

手机只使用别人提供的出口和内网，自己不当出口、不转发内网、不当中继，也不借出或借用公网 IP；控制台按网段指定的出口照样执行，应用里没有编辑自定义路由表的页面。同一时间安卓只允许一个 VPN 应用工作。

目前只在安卓 14 的虚拟机上核对过，还没有在真手机上试过。

## 编译

要有 JDK 17 以上、Rust、安卓 SDK（平台 37.1）和 NDK 29.0.14206865，`ANDROID_HOME` 指向 SDK：

```sh
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
cd android
./gradlew assembleRelease                       # 三种架构合在一个包里
./gradlew assembleDebug -Pwwg.abis=x86_64       # 只编一种，给虚拟机用
```

apk 在 `app/build/outputs/apk/`。Rust 部分默认用 `dist` 方式编译，很慢；开发时加环境变量 `WWG_PROFILE=release`。

**签名。**没有 `android/keystore.properties` 时，用本机的测试签名（`~/.android/debug.keystore`）。签名不同的包不能互相覆盖安装，要先卸载，加入的网络也就没有了。正式签名的密钥不能放进仓库；把它的位置写在 `keystore.properties` 里，这个文件已经被 git 忽略：

```properties
storeFile=/安全的地方/wwg.jks
storePassword=…
keyAlias=wwg
keyPassword=…
```

**检查。**`tests/check.sh android` 跑代码检查、单元测试，并编出测试签名的 apk。单元测试会核对四种语言的文字齐不齐，以及节点的提示改了说法之后 `Say.kt` 有没有跟着改。界面和 VPN 服务要在手机或虚拟机上手动看。

## 界面的文字

每种语言一个文件：`app/src/main/res/values`（英文，也是没有对应语言时用的）、`values-b+zh+Hans`、`values-b+zh+Hant`、`values-ja` 里的 `strings.xml`。节点只写简体中文，`Say.kt` 按原文找译文，没有收录的原样显示。
