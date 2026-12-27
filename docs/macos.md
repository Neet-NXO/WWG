# 在 macOS 上使用

要 macOS 13 以上，苹果芯片和 Intel 都行。可以当成员，也可以用命令行当控制器或独立中继。

## 安装

打开 `WWG.dmg`，把 WWG 拖进“应用程序”，再从那里打开。目前是自签名、没有经过苹果公证的版本，第一次打开会被系统拦下：到 系统设置 → 隐私与安全性，在“已阻止打开 WWG”旁边点“仍要打开”。

应用里点“安装”，输入一次密码，装上后台服务，再粘贴加入码。以后开机自动连接，不用打开应用，也不用登录。

## 命令行

装上后台服务以后就有 `wwg` 命令，用法与 Linux 上相同，见 `wwg help`。管理员账户可以直接用，不必加 `sudo`。

```sh
wwg status
wwg exit use nas               # 全局出口：上网和域名查询都经 nas
wwg exit off
wwg service off                # 暂时关闭，重新开机也不启动；wwg service on 再打开
sudo wwg service remove        # 卸载后台服务，保留身份和设置
sudo wwg ctl service install   # 在这台 Mac 上当控制器
```

## 装在哪里

| 位置 | 内容 |
| --- | --- |
| `/Library/PrivilegedHelperTools/wwg` | 后台服务的程序，归 root 所有；`/usr/local/bin/wwg` 指向它 |
| `/Library/LaunchDaemons/io.github.neet-nxo.wwg*.plist` | 开机启动 |
| `/Library/Application Support/wwg*` | 身份和设置，卸载时保留 |
| `/Library/Logs/WWG` | 日志 |

更新应用以后，它会提示更新后台服务。`wwg upgrade` 现在只能在 Linux 上用。

## 对系统的改动

只在运行时改动，停止后全部还原；被强行终止时，断网保护会留着，由自动重新启动的服务接手。服务起不来时用 `sudo wwg clean` 清除。

- 路由：不改原来的默认路由，用更具体的路由盖过它。使用全局出口时，出口不提供的协议（例如 IPv6）直接拒绝，不会从本地漏出去。
- DNS：写在系统的动态设置里，不改“网络”设置里的内容。
- 替别人转发（提供内网或当出口）时，打开系统的转发开关，并在系统自带的 `com.apple/` 锚点下面加上防火墙规则（pf）。停止后，开关恢复原值。

## 与 Linux 版的差别

没有二层模式，不能把自己的公网地址借给别的成员（可以借用别人的）。

## 自己编译

要有 Xcode、Rust 和 Node.js：

```sh
apps/macos/build.sh            # 结果是 target/out/WWG.dmg
```

`apps/macos/test.sh` 把做好的 dmg 装到本机，逐项核对后再卸载。它会改动服务、路由和 DNS，并删掉已经装好的 WWG，只能在专供测试的机器上运行。
