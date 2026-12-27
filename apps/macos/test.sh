#!/bin/bash
# 在 Mac 上检查做好的 dmg：装上应用和后台服务，加入网络，传数据，走全局出口，强行终止，最后卸载，每一步都核对。
# 会真的改动本机的服务、路由和 DNS，要能免密码 sudo，只在专供测试的机器上跑。
#
#     cargo build --release -p wwg-node --bin wwg --example mirror
#     apps/macos/test.sh target/out/WWG.dmg [截图目录]
#
# 对方由 examples/mirror.rs 扮演，在同一台 Mac 上；控制器也在本机，都用普通用户运行。
set -uo pipefail # 不用 -e：一步出错之后接着往下查，一次看到全部问题
cd "$(dirname "$0")/../.." || exit
dmg=$1
shots=${2-}
bin=${WWG_BIN-target/release}
app=/Applications/WWG.app
cli=$app/Contents/Helpers/wwg
work=$(mktemp -d)
pids=()
failed=0

say() { printf '\n== %s\n' "$*"; }
ok() { echo "  通过：$*"; }
bad() { echo "::error::$*" >&2; failed=1; }
set -E
trap 'bad "第 $LINENO 行出错：$BASH_COMMAND"' ERR
# expect 说明 命令…
expect() { local what=$1; shift; if "$@"; then ok "$what"; else bad "$what"; fi; }
json() { python3 -c "import json,sys; v=json.load(sys.stdin); print($1)"; }
until_ok() { for _ in $(seq "$1"); do "${@:2}" > /dev/null 2>&1 && return; sleep 0.2; done; return 1; }
via() { route -n get "$@" 2>/dev/null | awk '/interface:/{i=$2} /REJECT/{r=1} END{print r ? "reject" : i ? i : "none"}'; }
# shellcheck disable=SC2329 # 由 trap 调用
finish() {
    trap - ERR
    # macOS 自带的 bash 3.2 把空数组当作没有定义。
    for p in ${pids[@]+"${pids[@]}"}; do kill "$p" 2>/dev/null || true; done
    pkill -x WWG || true
    [ ! -e "$cli" ] || sudo "$cli" service remove > /dev/null 2>&1 || true
    sudo "$bin/wwg" clean > /dev/null 2>&1 || true
}
trap finish EXIT
shot() { # shot 名称 [应用的参数…]：重新打开应用，截下窗口
    [ -n "$shots" ] || return 0
    local name=$1; shift
    mkdir -p "$shots"
    pkill -x WWG || true
    sleep 0.5
    open -n -a "$app" --args "$@"
    sleep "${SETTLE-4}"
    screencapture -x "$shots/$name.png" || true
}
traces() {
    netstat -rn | awk '$3 !~ /[Ww]/ && $3 !~ /L/ {gsub(/r/, "", $3); print $1, $2, $3, $4}'
    echo 'list State:/Network/Service/wwg.*' | scutil
    sysctl net.inet.ip.forwarding
    find /var/run -maxdepth 1 -name 'wwg-*' 2>/dev/null || true
}

say "安装应用"
before=$(traces)
hdiutil attach -quiet -nobrowse -mountpoint "$work/dmg" "$dmg"
ls -la "$work/dmg"
rm -rf "$app"
ditto "$work/dmg/WWG.app" "$app"
hdiutil detach -quiet "$work/dmg"
xattr -w com.apple.quarantine "0083;00000000;Safari;" "$app/Contents/Helpers/wwg" # 和从网上下载的一样带着记号
codesign -dv "$app" 2>&1 | grep -E 'Identifier|Signature'
for f in "$cli" "$app/Contents/MacOS/WWG"; do expect "两种芯片都能用" lipo "$f" -verify_arch x86_64 arm64; done
xattr -dr com.apple.quarantine "$app"
"$cli" version
shot 1-安装

say "建立网络"
here=$(ipconfig getifaddr "$(via default)")
ctl() { "$bin/wwg" ctl --state "$work/ctl" --socket "$work/ctl.sock" "$@"; }
ctl init --host "$here" --name 家里 > /dev/null
"$bin/wwg" ctl --state "$work/ctl" --socket "$work/ctl.sock" up 2> "$work/ctl.log" & pids+=($!)
until_ok 50 ctl members
code=$(ctl code --auto --max 0 | grep -oE '[A-Za-z0-9_:.-]{40,}' | head -1)
nas() { "$bin/wwg" --state "$work/nas" --socket "$work/nas.sock" "$@"; }
dns=$(scutil --dns | awk '/nameserver\[0\]/{print $3; exit}')
MIRROR_DNS=$dns:53 "$bin/examples/mirror" --state "$work/nas" --socket "$work/nas.sock" 2> "$work/nas.log" & pids+=($!)
until_ok 50 nas status
nas join "$code" --name nas
nas offer --exit4 --route 192.168.77.0/24
ctl exit approve nas; ctl route approve nas

say "后台服务"
sudo "$cli" service install
expect "不用 sudo 就能操作" "$cli" status
ls -l /var/run/wwg /Library/PrivilegedHelperTools/wwg /usr/local/bin/wwg
shot 2-加入
"$cli" join "$code" --name MacBook
until_ok 50 sh -c "'$cli' status --json | grep -q '\"online\": true'"
"$cli" status
me=$("$cli" status --json | json 'v["me"]["addrs"][0]')
peer=$("$cli" status --json | json 'v["members"][0]["addrs"][0]')
id=$("$cli" status --json | json 'v["members"][0]["id"]')
tun=$("$cli" status --json | json 'v["tun"]')
echo "本机 ${me}，对方 ${peer}，网卡 $tun"

say "收发"
expect "能 ping 通对方" ping -c 5 -i 0.2 -t 5 "$peer"
expect "IPv6 也通" ping6 -c 3 -i 0.2 "$("$cli" status --json | json 'v["members"][0]["addrs"][1]')"
expect "能 ping 通自己" ping -c 1 -t 2 "$me"
expect "用 IPv6 也能 ping 通自己" ping6 -c 1 "$("$cli" status --json | json 'v["me"]["addrs"][1]')"
python3 - "$peer" <<'P'
import socket, sys, threading, time, hashlib, os
s = socket.create_server(("0.0.0.0", 5201)); size = 200 << 20; chunk = os.urandom(1 << 20); got = hashlib.sha256(); total = 0
def work():
    global total
    c, a = s.accept(); print("  对方看到的来源", a[0])
    while b := c.recv(1 << 18): got.update(b); total += len(b)
t = threading.Thread(target=work); t.start()
c = socket.create_connection((sys.argv[1], 5201), 10); want = hashlib.sha256(); t0 = time.time()
for _ in range(size >> 20): c.sendall(chunk); want.update(chunk)
c.close(); t.join(60); dt = time.time() - t0
ok = want.digest() == got.digest()
print(f"  {'通过' if ok else '失败'}：{total >> 20} MB，内容{'一致' if ok else '不一致'}，{total * 8 / dt / 1e6:.0f} Mbps（隧道里来回各走一次）")
sys.exit(not ok)
P
"$cli" test nas --bulk 4s || bad "测速"
expect "用设备名访问" sh -c "dscacheutil -q host -a name nas | grep -q '$peer'"
dscacheutil -q host -a name nas

say "界面"
python3 -c "
import socket,sys,time
c=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); b=bytes(1200); import math
for i in range(26000):
    c.sendto(b,('$peer',9)) if (i//2600)%3!=1 or i%5==0 else None
    time.sleep(0.0005+0.0004*math.sin(i/900))
" & pids+=($!)
SETTLE=14 shot 3-总览
SETTLE=6 shot 4-设备 --page "$id"
shot 5-出口 --page exits
shot 6-内网 --page lans
shot 7-设置 --page settings
SETTLE=7 shot 8-深色 -AppleInterfaceStyle Dark
pkill -x WWG || true

say "接入内网"
"$cli" lan use nas
until_ok 25 sh -c "[ \"\$(route -n get 192.168.77.5 | awk '/interface:/{print \$2}')\" = $tun ]"
expect "内网走隧道" [ "$(via 192.168.77.5)" = "$tun" ]
expect "上网不受影响" [ "$(via 1.1.1.1)" != "$tun" ]

say "全局出口"
up=$(via 1.1.1.1)
"$cli" exit use nas
until_ok 25 sh -c "ping -c1 -t1 1.1.1.1"
expect "上网走隧道" [ "$(via 1.1.1.1) $(via 200.1.1.1)" = "$tun $tun" ]
expect "IPv6 不从本地漏出去" [ "$(via -inet6 2606:4700::1111)" = reject ]
page=$(curl -sm 5 http://93.184.215.14/ || true); echo "  $page"
expect "网页经出口取回，来源是本机的隧道地址" [ "$page" = "经出口到达 93.184.215.14，来自 $me" ]
expect "域名由出口解析" sh -c "dscacheutil -flushcache; dscacheutil -q host -a name www.apple.com | grep -q ip_address"
"$cli" exit
"$cli" status | head -8
expect "承载没有绕进自己的隧道" sh -c "'$cli' status --json | grep -q '\"rtt_ms\"'"
SETTLE=5 shot 9-使用出口

say "强行终止"
sudo pkill -9 -f 'PrivilegedHelperTools/wwg'
now=$(via 1.1.1.1)
expect "没有从本地漏出去（${now}）" [ "$now" != "$up" ]
until_ok 50 ping -c1 -t1 1.1.1.1
expect "几秒内自动恢复" ping -c 2 -t 3 1.1.1.1
"$cli" exit off
until_ok 25 sh -c "[ \"\$(route -n get 1.1.1.1 | awk '/interface:/{print \$2}')\" = $up ]"
expect "不用出口之后照旧上网" curl -sfm 10 -o /dev/null https://www.apple.com

say "空闲时的占用"
sleep 12
pid=$(pgrep -f 'PrivilegedHelperTools/wwg')
used() { ps -o cputime= -p "$pid" | awk -F: '{print $1 * 60 + $2}'; }
a=$(used); sleep 20; b=$(used)
rss=$(ps -o rss= -p "$pid")
echo "  20 秒用了 $(echo "$b - $a" | bc) 秒处理器时间，内存 $((rss / 1024)) MB"
expect "几乎不占处理器" [ "$(echo "$b - $a < 0.1" | bc)" = 1 ]

say "开关"
"$cli" service off
until_ok 50 sh -c "'$cli' status --json | grep -q '\"off\": true'"
expect "关闭之后路由和 DNS 都还原" [ "$(via "$peer")" != "$tun" ]
shot 10-关闭
"$cli" service on
until_ok 50 ping -c1 -t1 "$peer"
expect "打开之后恢复连接" ping -c 2 -t 3 "$peer"

say "日志"
sudo cat /Library/Logs/WWG/wwg.log
expect "诊断资料" "$cli" debug "$work/debug.zip"
unzip -l "$work/debug.zip"

say "卸载"
pkill -x WWG || true
sudo "$cli" service remove
for f in /Library/PrivilegedHelperTools/wwg /usr/local/bin/wwg /Library/LaunchDaemons/io.github.neet-nxo.wwg.plist; do
    expect "删掉了 $f" [ ! -e "$f" ]
done
if after=$(traces) && diff <(echo "$before") <(echo "$after"); then ok "路由、DNS、转发开关都和安装前一样"; else bad "留下了痕迹"; fi
exit $failed
