# 在 Linux 上安装和维护

适用于 x86-64 和 ARM64。开机自动运行需要 systemd；没有 systemd 的系统也能装，只是要自己安排启动。

三个程序可以分别安装：

| 程序 | 作用 | 装在哪里 |
| --- | --- | --- |
| `wwg` | 成员 | 每台要入网的设备 |
| `wwg-ctl` | 控制器，同时是默认中继 | 一台有公网地址的机器 |
| `wwg-relay` | 独立中继，可选 | 另一台有公网地址的机器 |

## 安装

目前没有公开发布的版本，要[自己编译安装文件](#编译安装文件)。编好以后 `target/out` 里是安装脚本和程序，整个目录复制到要安装的机器上，在里面运行：

```sh
sudo sh install.sh                 # 成员
sudo sh install.sh wwg-ctl         # 控制器
sudo sh install.sh wwg-relay       # 独立中继
```

以后有了公开版本，一条命令就能安装，不必先下载：

```sh
curl -fsSL https://github.com/Neet-NXO/WWG/releases/latest/download/install.sh | sudo sh
curl -fsSL https://github.com/Neet-NXO/WWG/releases/latest/download/install.sh | sudo sh -s -- wwg-ctl
```

脚本会核对校验和，把程序放进 `/usr/local/bin`，把服务文件放进 `/etc/systemd/system`，然后启动服务并设为开机运行。除此之外不改动系统。

安装文件有两种，脚本自己选：先试 `gnu` 版，它的处理器占用较低，需要 glibc 2.28 以上（Debian 10、Ubuntu 20.04、RHEL 8 起）；运行不了就换 `musl` 版，它不依赖任何系统库。

## 建立网络

在控制器上：

```sh
sudo wwg-ctl init --host vpn.example.com --tls 443
sudo systemctl start wwg-ctl
sudo wwg-ctl code
```

`init` 会列出要在防火墙放行的端口。最后一条输出加入码。

控制器自带网页控制台，默认只在本机打开，网址用 `sudo wwg-ctl web` 查看。从别的电脑打开、对外提供的办法见 [README](../README.md#网页控制台)。

在每台设备上：

```sh
sudo wwg join --name laptop
```

按提示粘贴加入码，再回到控制器上批准。批准、出口、内网等用法见 [README](../README.md#用控制器建立网络)。

### 使用正式的 TLS 证书

不给证书时，控制器自己签发一张，能用，但自签证书容易被看出特别。证书的私钥通常只有管理员能读，而控制器不以管理员身份运行，所以让 systemd 转交。先运行 `sudo systemctl edit wwg-ctl`，写入：

```ini
[Service]
LoadCredential=cert.pem:/etc/letsencrypt/live/vpn.example.com/fullchain.pem
LoadCredential=key.pem:/etc/letsencrypt/live/vpn.example.com/privkey.pem
```

建立网络时填转交之后的位置：

```sh
sudo wwg-ctl init --host vpn.example.com --tls 443 \
    --cert /run/credentials/wwg-ctl.service/cert.pem --key /run/credentials/wwg-ctl.service/key.pem
```

证书只在启动时读取，续期后要重新启动服务。用 certbot 时，把 `systemctl restart wwg-ctl` 写进 `/etc/letsencrypt/renewal-hooks/deploy/` 下的一个可执行脚本。

`LoadCredential` 需要 systemd 247 以上（Debian 11、Ubuntu 22.04、RHEL 9 起）。

## 两台设备直连，不要控制器

只连两三台设备时，可以不装控制器。两边都只装 `wwg`，其中一台监听，最好是有公网地址或者路由器能映射端口的那台：

```sh
sudo wwg listen                            # 自动查找本机地址，也可以写明：--host home.example.com
```

它会给出加入码和要在防火墙放行的 UDP 端口。端口第一次运行时随机选定，以后不变；也可以用 `--port` 指定。在另一台上粘贴加入码：

```sh
sudo wwg connect
```

- 加入码默认只能用一次，24 小时内有效。再接一台，就在监听端再运行一次 `wwg listen`。
- 重启后两边都由系统服务自动恢复，不用再运行这两条命令。
- 监听端保存着整个网络的签名私钥，在 `/var/lib/wwg`。在监听端运行 `wwg leave`，或者用 `--purge` 卸载，整个网络随之解散。

## 升级

和安装一样再运行一次脚本。不写程序名时，本机装了哪些就升级哪些：

```sh
sudo sh install.sh
```

- 正在运行的服务会重新启动，成员的连接中断一两秒。没有运行的服务只换文件，不会被启动。
- 新版本启动不了时，脚本自动换回原来的版本并恢复运行，返回值为 1。
- 可以通过隧道远程升级：登录断开以后，脚本仍会做完。
- 脚本会覆盖 `/etc/systemd/system` 下的服务文件。自己的改动请用 `systemctl edit 服务名` 写，不会被覆盖。

## 卸载

```sh
sudo sh install.sh --uninstall             # 全部卸载，保留身份和设置
sudo sh install.sh --uninstall wwg         # 只卸载成员
sudo sh install.sh --purge wwg             # 连身份和设置一起删除
```

停止服务时，程序会还原路由、防火墙规则和 DNS。卸载不会把设备从网络里除名，请在控制器上运行 `wwg-ctl kick`。

控制器的 `/var/lib/wwg-ctl` 里有整个网络的签名私钥，`--purge` 也不会删除它，确实不要了再自己删。

## 备份和恢复控制器

```sh
sudo tar -czhf wwg-ctl-backup.tar.gz --owner=0 --group=0 -C /var/lib wwg-ctl
```

备份里有签名私钥，请妥善保管。在新机器上装好 `wwg-ctl` 后恢复：

```sh
sudo tar -xzf wwg-ctl-backup.tar.gz -C /var/lib
sudo systemctl start wwg-ctl
```

同一份备份只能有一个控制器在运行，先停掉旧的。新机器的地址不同时，要让 `init --host` 用过的域名指向它，所以建立网络时最好用域名。

## 日常检查

```sh
systemctl status wwg          # 服务是否在运行
journalctl -u wwg -f          # 日志
sudo wwg status               # 成员、线路
```

| 现象 | 原因和办法 |
| --- | --- |
| `wwg-ctl` 没有启动，状态里写着 `ConditionPathExists` 不满足 | 还没有建立网络，先运行 `wwg-ctl init` |
| 提示没有 `/dev/net/tun` | 在容器或精简的虚拟机里。请在宿主机上放行这个设备和 `NET_ADMIN` 权限 |
| `sudo: wwg: command not found` | 有的系统，sudo 不在 `/usr/local/bin` 里找程序。写完整路径 `sudo /usr/local/bin/wwg` |
| 停掉服务以后仍然上不了网 | 程序之前崩溃过，留着防止泄漏的规则。运行 `sudo wwg clean` |

## 没有 systemd 的系统

脚本只放好程序。请让系统在开机时以管理员身份运行 `wwg up`、`wwg-ctl run` 或 `wwg-relay up`。它们在前台运行，日志写到标准错误，收到 SIGTERM 时还原网络设置后退出。

## 编译安装文件

需要 Linux、Docker、Rust 1.90 以上、Node.js 22.18 以上（编译网页控制台）、musl-tools 和 git。在仓库里运行：

```sh
rustup target add $(uname -m)-unknown-linux-musl
tests/check.sh package             # 编译网页和全部程序，做出两种安装包，约 10 分钟
tests/check.sh install             # 可选：在 Debian 13 和 Ubuntu 22.04 的容器里试装一遍
```

结果在 `target/out`，只包含本机的处理器架构：要给 ARM64 的机器用，就在 ARM64 的机器上编译。

只给本机用时，不需要 Docker 和 musl-tools：

```sh
dist/build.sh gnu
sudo sh target/out/install.sh
```

这样编出来的程序只保证能在本机和更新的系统上运行。

## 发布新版本

改好 `Cargo.toml` 里的版本号，跑完 `tests/check.sh`，在 x86-64 和 ARM64 的机器上各编译一份。把全部 `wwg-linux-*.tar.gz` 和 `install.sh` 放进同一个目录，重新生成校验和，再上传成草稿，检查之后手动公开：

```sh
sha256sum -- *.tar.gz install.sh > SHA256SUMS
gh release create v0.1.0 --draft --title v0.1.0 -- *
```
