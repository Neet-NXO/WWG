#!/usr/bin/env python3
"""用网络命名空间搭测试拓扑。需要 root、iproute2、nftables、Python 3.12，以及编译好的 wwg-sim：

    cargo build --release -p wwg-sim        # 程序目录默认为 target/release，可用环境变量 WWG_BIN 指定

两种拓扑：

    with Lab() as lab:
        # 两个节点，中间是若干条经模拟器的链路；参数见 wwg-link --help，写成 (甲, 乙) 时两个方向不同
        a, b, (l0, l1) = lab.pair(dict(rate=1000, delay=25, loss=5), dict(rate=100, delay=40))
        a.ip4[0], b.ip4[1]                  # 各条链路上的地址
        l0.set(loss=0); l0.down(); l0.up(); l0.stats()

        # 公网，加若干站点。每个站点是一台路由器和它后面的主机
        net = lab.inet()
        ctl = net.site("ctl")                               # 没有地址转换，主机直接用公网地址
        home = net.site("home", nat=3, hosts=2, link=dict(rate=100, delay=10))
        home.hosts[0].spawn("wwg", ...)                     # 在主机里启动程序
        home.block_udp(); home.mtu(1400, blackhole=True)    # 运行中随时可改

nat 可为 1（全锥形）、3（端口受限）、4（对称）或 None。行为用 `lab.natcheck` 验证，见 test_lab.py。

所有命名空间、网卡、nftables 表的名字都以“wwg进程号”开头，且只存在于新建的命名空间里，默认命名空间不受影响。
清理由另一个进程负责：本进程无论怎样结束（包括 kill -9），它都会结束这些命名空间里的程序并删除命名空间。
万一连它也被杀掉，运行 `lab.py clean` 清除残留。

本机内核没有 netem，因此限速、延迟和丢包都由 wwg-sim 的程序模拟，见 `netem_available`。
"""
import contextlib
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BIN = Path(os.environ.get("WWG_BIN") or Path(os.environ.get("CARGO_TARGET_DIR") or ROOT / "target") / "release")
NETNS = Path("/run/netns")
ETC = Path("/etc/netns")  # ip netns exec 把这里同名目录下的文件挂到 /etc，mesh.py 用它换 resolv.conf
V6 = os.path.exists("/proc/sys/net/ipv6")


class LabError(Exception):
    pass


def run(*cmd, input=None):
    """运行到结束，返回标准输出；失败时带上错误输出。"""
    r = subprocess.run([str(x) for x in cmd], input=input, capture_output=True, text=True)
    if r.returncode:
        raise LabError(f"{' '.join(map(str, cmd))}：{(r.stderr or r.stdout).strip()}")
    return r.stdout


def netem_available():
    """内核是否带 netem。没有时 tc 报告不认识这种队列。"""
    with Lab() as lab:
        try:
            lab.ns("t").run("tc", "qdisc", "add", "dev", "lo", "root", "netem", "delay", "1ms")
        except LabError:
            return False
        return True


def spaces(prefix):
    return [n for n in os.listdir(NETNS) if n.startswith(prefix + "-")] if NETNS.exists() else []


def sweep(prefix):
    """结束名字以 prefix 开头的命名空间里的所有程序，再删除命名空间和它在 /etc/netns 里的目录。"""
    key = lambda s: (s.st_dev, s.st_ino)
    own, ids, opened = key(os.stat("/proc/self/ns/net")), set(), set()

    def kill():
        """结束这些命名空间里的程序；返回是否还有程序要等，包括正在建命名空间的 ip。"""
        busy = False
        for p in filter(str.isdigit, os.listdir("/proc")):
            with contextlib.suppress(OSError):
                if key(os.stat(f"/proc/{p}/ns/net")) in ids:
                    os.kill(int(p), signal.SIGKILL)
                    busy = True
                busy |= f"\0netns\0add\0{prefix}-".encode() in Path(f"/proc/{p}/cmdline").read_bytes()
        return busy

    with contextlib.ExitStack() as files:
        # 删掉名字之后再看几次：刚启动的程序可能还没有进入命名空间；被强行结束的脚本，它启动的 ip 可能还在建命名空间。
        quiet, end = 0, time.monotonic() + 30
        while quiet < 5:
            names = spaces(prefix)
            if time.monotonic() > end:
                raise LabError(f"30 秒内没能清理干净：{' '.join(names)}")
            # 按编号认命名空间，并一直打开着，免得编号被重复使用。无论如何都不能碰本机自己的命名空间。
            for n in set(names) - opened:
                with contextlib.suppress(FileNotFoundError):  # 可能有人同时在清理
                    ids |= {key(os.fstat(files.enter_context(open(NETNS / n)).fileno()))} - {own}
                    opened.add(n)
            busy = kill()
            if not busy:
                for n in names:
                    subprocess.run(["ip", "netns", "del", n])
                    opened.discard(n)
            quiet = 0 if busy or names else quiet + 1
            time.sleep(0.01)
    for p in ETC.glob(prefix + "-*"):
        shutil.rmtree(p, ignore_errors=True)


class Ns:
    """一个命名空间。ip4、ip6 为各接口的地址，由拓扑填写。"""

    def __init__(self, lab, name):
        self.lab, self.label, self.name = lab, name, f"{lab.id}-{name}"
        self.ip4, self.ip6 = [], []
        run("ip", "netns", "add", self.name)
        self.ip("link set lo up")
        # 缓冲放大到够 1 Gbps、200 ms 用；不记住上一条连接的结果，免得各次测试互相影响。
        self.sysctl("net.ipv4.tcp_rmem=4096 262144 134217728", "net.ipv4.tcp_wmem=4096 262144 134217728", "net.ipv4.tcp_no_metrics_save=1")

    def ip(self, *lines):
        """执行若干条 ip 命令，省略开头的 ip。"""
        run("ip", "-n", self.name, "-batch", "-", input="\n".join(lines) + "\n")

    def run(self, *cmd, input=None):
        return run("ip", "netns", "exec", self.name, *cmd, input=input)

    def spawn(self, *cmd, cpu=None, **kw):
        """在后台启动程序，返回 Popen；cpu 为只许使用的核心。拓扑拆除时自动结束。"""
        cmd = ["ip", "netns", "exec", self.name, *map(str, cmd)]
        if cpu is not None:
            cmd = ["taskset", "-c", str(cpu), *cmd]
        p = subprocess.Popen(cmd, **{"stdin": subprocess.DEVNULL, **kw})
        self.lab.procs.append(p)
        return p

    def sysctl(self, *items):
        self.run("sysctl", "-qw", *items)

    def nft(self, *lines):
        self.run("nft", "-f", "-", input="\n".join(lines) + "\n")

    def socket(self, *args):
        """属于这个命名空间的套接字，在本进程里使用。"""
        with open("/proc/thread-self/ns/net") as home, open(NETNS / self.name) as there:
            os.setns(there.fileno(), os.CLONE_NEWNET)
            try:
                return socket.socket(*args)
            finally:
                os.setns(home.fileno(), os.CLONE_NEWNET)

    def block_udp(self, on=True, spare="lo"):
        """丢弃进入这个命名空间的 UDP 包，从网卡 spare 进来的除外。发送的一方不会得到错误，与网络封锁 UDP 时一样。"""
        t = f"{self.lab.id}udp"
        rule = f"table inet {t} {{ chain in {{ type filter hook prerouting priority raw; meta l4proto udp iifname != {{ lo, {spare} }} drop; }}; }}"
        self.nft(f"table inet {t} {{}}\ndelete table inet {t}\n" + (rule if on else ""))


class Link:
    """经模拟器的一条链路，两端的网卡同名。"""

    def __init__(self, lab, a, b, dev, shape):
        exe = lab.exe("wwg-flowlink" if "flow" in shape else "wwg-link")
        self.dev = dev
        cmd = [exe, "--a", a.name, "--b", b.name, "--if", dev, *(y for k, v in shape.items() for y in (f"--{k}", self.text(v)))]
        pipe = subprocess.PIPE
        self.proc = subprocess.Popen(cmd, stdin=pipe, stdout=pipe, stderr=pipe, text=True)
        lab.procs.append(self.proc)
        self.reply()

    @staticmethod
    def text(v):
        return ",".join(map(str, v)) if isinstance(v, (tuple, list)) else str(v)

    def reply(self):
        line = self.proc.stdout.readline()
        if not line:
            raise LabError(f"链路模拟器已退出：{self.proc.stderr.read().strip()}")
        r = json.loads(line)
        if "error" in r:
            raise LabError(r["error"])
        return r

    def command(self, text):
        self.proc.stdin.write(text + "\n")
        self.proc.stdin.flush()
        return self.reply()

    def set(self, **shape):
        self.command(" ".join(f"{k} {self.text(v)}" for k, v in shape.items()))

    def down(self):
        self.command("down")

    def up(self):
        self.command("up")

    def stats(self):
        return self.command("stats")


class Site:
    """一台路由器和它后面的主机。gw 是路由器，hosts 是主机，public4 是外面看到的地址。"""

    def __init__(self, net, name, nat, hosts, link, lan):
        if nat not in (None, 1, 3, 4):
            raise LabError("nat 须为 None、1、3 或 4")
        lab, core = net.lab, net.core
        k = len(net.sites) + 1
        if k > 250:
            raise LabError("站点太多")
        self.nat, self.gw = nat, lab.ns(name + "-gw")
        # 用普通的公网网段。专供文档和测速的网段，会被程序当作不是公网地址。都只在命名空间里，不会发到外面。
        self.lan4 = (lan or f"192.168.{k}.0/24" if nat else f"11.0.{k}.0/24").removesuffix(".0/24")
        self.lan6, wan4, wan6 = f"2600:0:{k:x}:", f"11.1.{k}", f"2600:1:{k:x}:"
        self.wan, self.bridge = lab.dev(f"w{k}"), lab.dev("lan")
        if link is None:
            self.link = None
            core.ip(f"link add {self.wan} type veth peer name {self.wan} netns {self.gw.name}")
        else:
            self.link = Link(lab, core, self.gw, self.wan, link)
        up = f"link set {self.wan} mtu 1500 txqueuelen 10000 up"
        core.ip(up, f"addr add {wan4}.1/30 dev {self.wan}")
        self.gw.ip(up, f"addr add {wan4}.2/30 dev {self.wan}", f"link add {self.bridge} type bridge",
                   f"link set {self.bridge} up", f"addr add {self.lan4}.1/24 dev {self.bridge}")
        self.gw.sysctl("net.ipv4.ip_forward=1")
        if os.path.exists("/proc/sys/net/bridge"):  # 内网主机之间的包不经过防火墙
            self.gw.sysctl("net.bridge.bridge-nf-call-iptables=0", "net.bridge.bridge-nf-call-ip6tables=0")
        self.routes = {4: (f"{wan4}.1", f"{self.lan4}.0/24")}
        if not nat:
            core.ip(f"route add {self.lan4}.0/24 via {wan4}.2")
        if net.v6:
            core.ip(f"addr add {wan6}:1/64 dev {self.wan} nodad", f"route add {self.lan6}:/64 via {wan6}:2")
            self.gw.sysctl("net.ipv6.conf.all.forwarding=1")
            self.gw.ip(f"addr add {wan6}:2/64 dev {self.wan} nodad", f"addr add {self.lan6}:1/64 dev {self.bridge} nodad")
            self.routes[6] = (f"{wan6}:1", f"{self.lan6}:/64")
        self.hosts = []
        for i in range(hosts):
            h, port, eth = lab.ns(name + (str(i) if hosts > 1 else "")), lab.dev(f"h{i}"), lab.dev("eth")
            self.gw.ip(f"link add {port} type veth peer name {eth} netns {h.name}", f"link set {port} master {self.bridge} up")
            h.ip4.append(f"{self.lan4}.{10 + i}")
            h.ip(f"link set {eth} up", f"addr add {h.ip4[0]}/24 dev {eth}", f"route add default via {self.lan4}.1")
            if net.v6:
                h.ip6.append(f"{self.lan6}:{10 + i}")
                h.ip(f"addr add {h.ip6[0]}/64 dev {eth} nodad", f"route add ::/0 via {self.lan6}:1")
            self.hosts.append(h)
        self.public4 = f"{wan4}.2" if nat else self.hosts[0].ip4[0] if hosts else None
        self.mtu(1500)
        if nat:
            self.translate()

    def translate(self):
        """地址转换，加上家用路由器都有的状态防火墙（IPv6 也受它保护）。"""
        t, wan = self.gw.lab.id, self.wan
        # 外面先到的包必须在这里丢掉。否则内核会给它记一条连接，占住那个端口，随后内网主机联系同一地址时就换了端口，
        # 打洞必然失败；真实的路由器都会丢弃。
        guard = f"""
            chain in {{ type filter hook input priority filter; iifname {wan} ct state new drop; }}
            chain through {{ type filter hook forward priority filter; ct status dnat accept; iifname {wan} ct state new drop; }}"""
        # 全锥形：记住每个外部端口属于谁，此后谁发来的都转给它。两台内网主机用了同一个端口时，后来的那台以普通方式工作。
        # 连接由外面发起时，内网主机是连接里回答的一方。
        cone = f"""
            map cone {{ type inet_service : ipv4_addr . inet_service; size 65535; flags dynamic,timeout; timeout 5m; }}
            chain learn {{ type filter hook postrouting priority srcnat + 10;
                oifname {wan} meta nfproto ipv4 udp sport 1-65535 ct direction original update @cone {{ udp sport : ct original ip saddr . ct original proto-src }};
                oifname {wan} meta nfproto ipv4 udp sport 1-65535 ct direction reply update @cone {{ udp sport : ct reply ip saddr . ct reply proto-src }}; }}
            chain pre {{ type nat hook prerouting priority dstnat; iifname {wan} meta nfproto ipv4 dnat ip to udp dport map @cone; }}"""
        self.gw.nft(f"""table inet {t} {{ {guard} {cone if self.nat == 1 else ""}
            chain post {{ type nat hook postrouting priority srcnat;
                oifname {wan} meta nfproto ipv4 masquerade {"random,fully-random" if self.nat == 4 else ""}; }}
            }}""")

    def forward(self, proto, port, host=0):
        """在路由器上手动转发一个端口（IPv4），外部端口与内部相同。"""
        self.gw.nft(f"""table inet {self.gw.lab.id}f{port} {{ chain pre {{ type nat hook prerouting priority dstnat - 5;
            iifname {self.wan} {proto} dport {port} dnat ip to {self.hosts[host].ip4[0]}; }}; }}""")

    def mtu(self, n, blackhole=False):
        """这个站点进出的包都不得超过 n 字节。主机的网卡仍是 1500，只能靠探测或 ICMP 发现；
        blackhole 时连 ICMP 也不发，过大的包无声消失。"""
        for v, (via, lan) in self.routes.items():
            self.gw.ip(f"route replace {'::/0' if v == 6 else '0.0.0.0/0'} via {via} dev {self.wan} mtu lock {n}",
                       f"route replace {lan} dev {self.bridge} proto kernel {'metric 256 ' if v == 6 else ''}mtu lock {n}")
        t = f"{self.gw.lab.id}hole"
        rule = f"""table inet {t} {{ chain out {{ type filter hook output priority filter;
            icmp type destination-unreachable icmp code frag-needed drop; icmpv6 type packet-too-big drop; }}; }}"""
        self.gw.nft(f"table inet {t} {{}}\ndelete table inet {t}\n" + (rule if blackhole else ""))

    def block_udp(self, on=True, out=False):
        """站点进出的 UDP 全部丢弃，out 时只丢发出去的；同一站点内的主机之间不受影响。"""
        self.gw.block_udp(on, self.wan if out else "lo")


class Inet:
    """公网：一台路由器，每个站点各有一条线路接到它。"""

    def __init__(self, lab, v6):
        if v6 and not V6:
            raise LabError("本机内核没有启用 IPv6")
        self.lab, self.v6, self.sites, self.core = lab, v6, [], lab.ns("net")
        self.core.sysctl("net.ipv4.ip_forward=1", *(["net.ipv6.conf.all.forwarding=1"] if v6 else []))

    def site(self, name, nat=None, hosts=1, link=None, lan=None):
        """主机多于一台时，命名空间名后面加 0、1……
        link：线路经模拟器时的参数，字典；默认是不限速、无延迟的直连。a 到 b 为公网到站点。之后用 site.link 改。
        lan：内网网段，形如 "192.168.1.0/24"，用来让几个站点的网段相同。"""
        s = Site(self, name, nat, hosts, link, lan)
        self.sites.append(s)
        return s


class Lab:
    def __init__(self, bin=None):
        self.id, self.bin, self.guard = f"wwg{os.getpid()}", Path(bin or BIN), None
        self.procs = []  # 启动过的程序，退出时回收

    def __enter__(self):
        if os.geteuid():
            raise LabError("需要 root")
        if self.guard:
            raise LabError("同一个进程里一次只能有一个 Lab")
        if spaces(self.id) or any(ETC.glob(self.id + "-*")):  # 进程号被重复使用时，可能有很久以前的残留
            sweep(self.id)
        # 管道的写入端只在本进程里；本进程一结束，对方就读到末尾，开始清理。
        # 另立会话，因此终端里按 Ctrl-C 不会连它一起中断。
        self.guard = subprocess.Popen([sys.executable, "-I", __file__, "guard", self.id], stdin=subprocess.PIPE, start_new_session=True)
        return self

    def __exit__(self, *_):
        self.guard.stdin.close()
        # 清理时再按 Ctrl-C 也不必担心：等不等它，它都会做完。
        if self.guard.wait():
            sweep(self.id)  # 它被杀掉或出错时自己动手
        self.guard = None
        for p in self.procs:
            p.wait()
            for f in filter(None, (p.stdin, p.stdout, p.stderr)):
                with contextlib.suppress(OSError):  # 管道里没写完的命令已经没人要了
                    f.close()
        self.procs.clear()

    def exe(self, name):
        if not (self.bin / name).exists():
            raise LabError(f"没有 {self.bin / name}；先编译，或用环境变量 WWG_BIN 指定目录")
        return self.bin / name

    def dev(self, suffix):
        """网卡名。系统规定不超过 15 字节，因此后缀不超过 5 字节。"""
        return self.id + suffix

    def ns(self, name):
        return Ns(self, name)

    def pair(self, *shapes):
        """两个节点，每个参数字典对应一条链路。第 k 条的地址为 10.9.k.1、10.9.k.2，IPv6 为 fd09:k::1、fd09:k::2。"""
        a, b, links = self.ns("a"), self.ns("b"), []
        for k, s in enumerate(shapes or [{}]):
            dev = self.dev(f"lk{k}")
            links.append(Link(self, a, b, dev, s))
            for i, n in enumerate((a, b), 1):
                n.ip(f"link set {dev} mtu 1500 txqueuelen 10000 up", f"addr add 10.9.{k}.{i}/24 dev {dev}")
                n.ip4.append(f"10.9.{k}.{i}")
                if V6:
                    n.ip(f"addr add fd09:{k:x}::{i}/64 dev {dev} nodad")
                    n.ip6.append(f"fd09:{k:x}::{i}")
        return a, b, links

    def inet(self, v6=V6):
        return Inet(self, v6)

    def natcheck(self, inner, x, y, v6=False, wait=300):
        """从主机 inner 出发，用两台公网主机 x、y 检查地址转换的行为，返回 wwg-natcheck 的结果。"""
        ip = lambda n: (n.ip6 if v6 else n.ip4)[0]
        args = [a for n in (x, y) for a in ("--outer", f"{n.name}={ip(n)}")]
        return json.loads(run(self.exe("wwg-natcheck"), "--inner", inner.name, *args, "--wait", wait))


def main():
    if sys.argv[1:2] == ["guard"]:
        sys.stdin.buffer.read()
        sweep(sys.argv[2])
    elif sys.argv[1:] == ["clean"]:
        names = [re.match(r"(wwg(\d+))-", n) for d in (NETNS, ETC) if d.exists() for n in os.listdir(d)]
        for prefix in {m[1] for m in names if m and not os.path.exists(f"/proc/{m[2]}")}:
            print("清理", prefix)
            sweep(prefix)
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
