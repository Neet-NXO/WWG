# WWG

后量子加密的二层/三层组网隧道。设备用加入码入网后，彼此直连；连不通时经中继转发，仍然端到端加密。可以由控制器管理一张网，也可以像 WireGuard 那样两台设备直接连。

- 线上每个字节都与随机数无法区分：没有魔数、类型字节、固定长度的握手、固定端口和固定的保活间隔。每包开销 24 字节。
- 只用后量子算法（ML-KEM-768、ML-DSA-65），没有经典算法可以回退。
- 同一条链路可以同时使用 UDP、TCP、TLS，多条并行；一种被封锁或变差时自动换用别的，连接不断，也不丢包。
- 丢包率超过 0.2% 时自动开启前向纠错（FEC），高延迟、高丢包的线路仍能跑满。
- 可以穿透对称型 NAT。不广播 ARP。

协议规范、FEC 指南与实现设计：[docs/design.md](docs/design.md)。

> 目前是开发版。协议没有经过形式化验证，线上格式还可能改动；请先在测试环境使用。

## 平台

| 平台 | 状态 |
| --- | --- |
| Linux（x86-64、ARM64） | 可用，三层和二层 |
| macOS 13 以上（苹果芯片、Intel） | 测试版，三层；见 [docs/macos.md](docs/macos.md) |
| 安卓 8.0 以上 | 测试版，见 [docs/android.md](docs/android.md) |
| Windows、iOS | 正在编写 |

## 安装

Linux 用安装脚本，适用于 x86-64 和 ARM64。它会问这台机器用来做什么，然后装好、连上：

```sh
curl -fsSL https://github.com/Neet-NXO/WWG/releases/latest/download/install.sh | sudo sh
```

以后用 `sudo wwg upgrade` 升级，新版本启动不了时自动换回；用 `sudo wwg uninstall` 卸载。机器连不上 GitHub 时，用发布页上的离线安装包 `wwg-linux-offline.zip`。写进自动化脚本、离线安装、备份等说明见 [docs/install.md](docs/install.md)。

也可以自己编译，需要 Rust 1.90 以上、一个 C 编译器、Node.js 22.18 以上和 Python 3：

```sh
dist/build.sh gnu
sudo sh target/out/install.sh
```

## 两台设备直连

不需要控制器。先定哪台监听、哪台发起：监听端要能从外面连进来，发起端在什么网络后面都行。

在监听端：

```sh
sudo wwg listen --host vpn.example.com     # --host 是对方找到这台设备用的域名或公网地址
```

它会给出一张加入码和要在防火墙放行的端口。在发起端：

```sh
sudo wwg connect <加入码>
```

- 密钥、隧道地址、端口都自动生成，不用抄公钥，也不用写配置文件。加入码里带着监听端的公钥指纹，发起端据此确认连上的确实是它。
- 不写 `--host` 时，自动使用本机的公网地址，或者路由器愿意映射的地址；都没有时会提示。
- 加入码默认只能用一次，24 小时内有效，用了就直接入网，不用批准。`--hours N` 改有效期，`--max N` 允许多台共用。请通过可信的途径传给对方。
- 再接一台设备，就在监听端再运行一次 `wwg listen`，已有的连接不受影响。发起端之间也会互相直连。
- 只放行 TCP 或 HTTPS 的网络：监听时加上 `--tcp 端口` 或 `--tls 端口`。
- 两端都记得自己的角色。后台服务没有运行时，这两条命令在前台运行它；以后用 `systemctl enable --now wwg` 启动，会自动恢复连接。
- 在监听端用 `wwg members` 查看设备，`wwg kick <设备>` 移出。`wwg leave` 在发起端是离开，在监听端是解散。
- 宣告内网、当出口、二层模式与下文相同，区别只是不需要批准，对方自己选用即可。

## 用控制器建立网络

**1. 控制器。**放在一台有公网地址的机器上，它同时是默认的中继。它管理成员，但看不到成员之间的流量内容。

```sh
sudo wwg ctl init --host vpn.example.com --tls 443   # --tls 可省略；打开后，只放行 HTTPS 的网络也能连上
sudo systemctl start wwg-ctl
sudo wwg ctl code --hours 24                         # 输出加入码
```

- `init` 会列出需要在防火墙放行的端口，端口默认随机。
- 开了 `--tls` 而没有给证书时，程序自己签发一张。自签证书本身就是一种特征，最好用 `--cert 证书.pem --key 私钥.pem` 换成域名的正式证书，做法见[安装文档](docs/install.md#使用正式的-tls-证书)。
- 加入码默认 24 小时内可用 50 次。`--once` 只能用一次，`--max N` 改次数，`--auto` 免批准。免批准的加入码谁拿到谁就能进网，请只在自己手里短期使用。

**2. 成员。**在每台设备上：

```sh
sudo wwg join --name laptop      # 按提示粘贴加入码。不要写在命令行里：本机的其他用户能从进程列表看到
sudo wwg status                  # 显示本机编号
```

**3. 批准**（加入码没有带 `--auto` 时）。设备名是对方自己报的，所以先核对编号，再按编号批准：

```sh
sudo wwg ctl pending             # 列出等待批准的设备和编号，应与那台设备上 wwg status 显示的一致
sudo wwg ctl approve <编号>
```

## 常用操作

接入某台设备身后的内网：

```sh
sudo wwg offer --route 192.168.10.0/24     # 在那台设备上宣告
sudo wwg ctl route approve office          # 在控制器上批准
sudo wwg lan use office                    # 在自己的设备上选择接入
```

内网里的设备默认只能应答，不能主动连进隧道。两地互联时，在宣告内网的设备上允许它们：`sudo wwg set 'inward=["192.168.10.0/24"]'`。

### 出口

先让一台设备能当出口：

```sh
sudo wwg offer --exit                      # 在做出口的设备上
sudo wwg ctl exit approve tokyo            # 在控制器上
```

在自己的设备上有两种用法，可以同时使用：

```sh
sudo wwg exit use tokyo                                # 全局出口；auto 为自动选，off 为停用
sudo wwg exit add 203.0.113.0/24 --via paris           # 自定义路由表：这个网段走另一个出口
sudo wwg exit add 198.51.100.0/24 --via direct         # 这个网段直连
sudo wwg exit add - --via tokyo < 网段列表.txt          # 从文件读，每行一个网段
sudo wwg exit                                          # 查看：每个网段走哪里、能不能走、为什么
```

- 设了全局出口，全部域名就都交给出口设备解析，本地网络看不到查询。只用路由表时不改动 DNS。
- 更具体的网段优先，与添加的先后无关。
- 出口失效时默认断网，不会悄悄改走本地网络；要允许回落，运行 `sudo wwg set fallback=true`。
- 当出口的设备只转发去公网的流量，不会让人进入它所在的内网。内网要另外宣告和批准。
- 使用出口期间如果程序崩溃，也保持断网，等系统服务把它重新拉起来。停掉服务以后仍然不通时，运行 `sudo wwg clean` 清除留下的规则。
- 在容器里运行时需要 `NET_ADMIN` 权限和 `/dev/net/tun`。`/proc/sys` 只读时，请在宿主机上打开 `net.ipv4.ip_forward`，否则不能当出口或内网路由。

### 把远端多出来的公网 IP 搬到本地用

远端除了自己上网用的 IP，还有额外的公网 IP 时，可以把额外的那个整个交给另一台设备。以 `203.0.113.10` 为例：

```sh
sudo wwg offer --ip 203.0.113.10                       # 在远端：拿出这个 IP
sudo wwg exit use tokyo --ip 203.0.113.10              # 在本地：借用它，同时把远端作为全局出口
```

本地的隧道网卡上就有了这个 IP。往外连时对方看到的来源是它；外面连它的任何端口，都直接到本地的机器。远端只转发，不改写地址，出去时按它自己的默认路由走。

不想让全部流量都走远端时，只借用 IP，程序绑定到这个 IP 才经过远端：

```sh
sudo wwg exit add --ip 203.0.113.10 --via tokyo
curl --interface 203.0.113.10 https://example.com
sudo wwg exit rm --ip 203.0.113.10                     # 归还；wwg exit off 也会归还从全局出口借来的
```

- **这个 IP 的全部端口都直接暴露在本地机器上**，不再经过家里路由器的防火墙。请先在本地设好防火墙，只放行要用的端口。
- 远端要留一个 IP 给自己：正在用来上网的那个不能借出。
- IP 可以已经配在远端的网卡上，也可以只是机房分给它、没有配置。云服务器的公网 IP 往往对应网卡上的一个内网地址，这时两边都写那个内网地址。
- 可以一次写几个 `--ip`，IPv4、IPv6 都行；远端也可以拿出一整段，如 `--ip 203.0.113.8/29`。同一个 IP 同时只能给一台设备用，先到先得。
- `wwg offer` 每次都要写全：同时还当出口的，写成 `wwg offer --exit --ip 203.0.113.10`。
- 用控制器的网络，借出和借用都要批准：`sudo wwg ctl lend approve tokyo`、`sudo wwg ctl lend approve laptop`。双端直连不用批准。
- 归还、停掉服务之后，远端恢复原样，这个 IP 重新归它自己。要借而没有借到时本地不通，不会悄悄换成别的来源。

查看线路质量：

```sh
sudo wwg test office                       # 延迟、抖动、丢包、纠错后丢包、冗余、路径 MTU、加密方式
sudo wwg test office --bulk 10s            # 另测 10 秒满速
```

限制承载，例如完全不用 UDP：`wwg carrier allow tcp,tls`。

全部命令见 `wwg help` 和 `wwg ctl help`。

## 网页控制台

控制器自带网页控制台，管理接口与 NetBird 0.86 的相同。默认只在控制器本机的 127.0.0.1:9180 打开：

```sh
sudo wwg ctl web                                    # 显示网址；第一次使用时带着建立管理员用的建立码
ssh -L 9180:127.0.0.1:9180 用户@控制器              # 在自己的电脑上运行，再打开同一个网址
```

也可以直接对外提供，这时一律用 HTTPS。改完要重新启动 `wwg-ctl`：

```sh
sudo wwg ctl web on 0.0.0.0:9180 --domain vpn.example.com --cert 证书.pem --key 私钥.pem   # 不给证书时自签
sudo wwg ctl web on 127.0.0.1:9180 --domain vpn.example.com --proxied                      # 由自己的反向代理提供 HTTPS
sudo wwg ctl web off
sudo wwg ctl web password admin@example.com         # 忘了密码时重设
```

命令行和网页可以同时使用，改的是同一个网络。

合规检查可以按国家和城市限制设备，设备列表也会显示它们在哪里。这要用一份地区数据库，控制器不会自己去下载，由管理员在网页上点一下，或者运行：

```sh
sudo wwg ctl web geo update                         # 只有国家，下载 4 MB；加 --cities 带上城市，下载 60 MB，占盘 125 MB
sudo wwg ctl web geo use GeoLite2-City.mmdb         # 用自己的 MaxMind DB 格式的文件
```

下载的是 [DB-IP](https://db-ip.com) 的免费版，每月更新一次，许可是 CC BY 4.0。位置按设备连接控制器时的公网地址判断；查不到地址所在地的设备，一律算不合格。

## 控制器的维护

- 状态在 `/var/lib/wwg-ctl`，含有网络的签名私钥，只能由管理员读取。备份它就备份了整个网络。请备份文件，不要用虚拟机快照：恢复快照会让随机数和时间戳倒退。
- 磁盘写满时，已有成员照常通信；不能存盘的改动（批准、踢出、新的加入码）会明确报错，不会假装成功。腾出空间后自动恢复。
- 从旧备份恢复之后，备份之后踢出的成员会重新成为成员，已经用过的一次性加入码也会重新可用，请重新处理一遍。
- 自动批准网段的规则请写明标签。范围很宽又不限标签时，成员可以用更具体的网段引走别人的流量。
- 踢出成员（`wwg ctl kick`）会自动更换网络密钥。如果它手里有可以重复使用、免批准的加入码，请一并作废（`wwg ctl codes`、`wwg ctl drop-code`）。

## 测试

`tests/check.sh` 跑全部检查，做出安装包。仓库不用 GitHub Actions，合并之前在本机跑一遍。需要的工具见脚本开头。

```sh
tests/check.sh                                         # 全部，在 4 核的机器上约 40 分钟
tests/check.sh lint unit                               # 只跑这两步
cargo test                                             # 单元测试
cargo build --release -p wwg-node -p wwg-sim
sudo python3 tests/net/test_mesh.py -j 3               # 在网络命名空间里真实组网：各种 NAT、封锁、换地址、出口、借用公网 IP、中继
sudo python3 tests/bench/bench.py tun -s wwg           # 单核 1 Gbps 链路测速
```

最后两个需要 Linux 和管理员权限。它们在独立的网络命名空间里运行，不改动本机网络。

`tests/install/test_install.py` 检查安装脚本，会在本机真的安装和卸载，只在用完就丢的机器或容器里运行；`tests/install/container.sh debian:13` 替你准备好这样的容器。

## 目录

`crates/` 是代码，划分见设计文档第 1 节；`dist/` 是安装脚本、打包脚本和服务文件；`tests/net` 是组网检查，`tests/bench` 是测速。

许可证：MIT。
