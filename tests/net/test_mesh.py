#!/usr/bin/env python3
"""用正式程序组网的端到端检查。需要 root 和编译好的 wwg、wwg-sim：

    cargo build --release && tests/net/test_mesh.py [-j 同时跑几项] [名称 …]

程序目录用 WWG_NODE（正式程序）和 WWG_BIN（模拟器）指定。失败时设 WWG_KEEP=1 会保留日志目录。
"""
import contextlib
import http.server
import io
import ipaddress
import itertools
import json
import os
import queue
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import traceback
import types
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lab import V6, Lab  # noqa: E402
from mesh import Mesh, Web, until  # noqa: E402

TESTS = {}


def eq(a, b, what=""):
    if a != b:
        raise AssertionError(f"{what}：得到 {a!r}，应为 {b!r}")


def check(ok, what):
    if not ok:
        raise AssertionError(what)


class Echo:
    """记录来访者地址的 TCP 服务，用来看出口的公网地址。"""

    def __init__(self, ns, port=7777, v6=False):
        self.s = ns.socket(socket.AF_INET6 if v6 else socket.AF_INET, socket.SOCK_STREAM)
        self.s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if v6:
            self.s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        self.s.bind(("::" if v6 else "0.0.0.0", port))
        self.s.listen(16)
        self.at = (([*ns.ip6, ""] if v6 else [*ns.ip4, ""])[0], port)
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while True:
            c, who = self.s.accept()
            c.sendall(who[0].encode())
            c.close()


class Sink:
    """收通知和事件的网址，在 `ns` 的 127.0.0.1 上。"""

    url = "http://127.0.0.1:7070/hook"

    def __init__(self, ns):
        self.all = queue.Queue()
        got, s = self.all, ns.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

        class Take(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                v = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                self.send_response(204)
                self.end_headers()
                got.put((self.headers["X-Key"], v))

            def log_message(self, *_):
                pass

        self.http = http.server.ThreadingHTTPServer(("127.0.0.1", 7070), Take, bind_and_activate=False)
        self.http.socket.close()
        self.http.socket = s
        self.http.server_bind()
        self.http.server_activate()
        threading.Thread(target=self.http.serve_forever, daemon=True).start()

    def next(self, seconds=15):
        try:
            return self.all.get(timeout=seconds)
        except queue.Empty:
            raise AssertionError("等不到通知") from None

    def close(self):
        self.http.shutdown()
        self.http.server_close()


class Names:
    """一个 DNS 服务器：任何 A 查询都回答 answer，AAAA 查询回答 six，记下来访者的地址。长名字用 TCP 才给得全。"""

    def __init__(self, ns, answer, six=None):
        self.answer, self.six, self.seen, self.at = answer, six, [], ns.ip4[0]
        u = ns.socket(socket.AF_INET, socket.SOCK_DGRAM)
        t = ns.socket(socket.AF_INET, socket.SOCK_STREAM)
        t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        for s in (u, t):
            s.bind((self.at, 53))
        t.listen(8)
        threading.Thread(target=self.udp, args=(u,), daemon=True).start()
        threading.Thread(target=self.tcp, args=(t,), daemon=True).start()

    def reply(self, q, most):
        end = q.index(0, 12) + 5
        rr = b"\xc0\x0c\0\1\0\1\0\0\0\0\0\4" + socket.inet_aton(self.answer)
        n = 100 if b"big" in q else 1
        if q[end - 4 : end - 2] == b"\0\x1c":
            rr = b"\xc0\x0c\0\x1c\0\1\0\0\0\0\0\x10" + socket.inet_pton(socket.AF_INET6, self.six or "::")
            n = n if self.six else 0
        r = q[:2] + b"\x81\x80\0\1" + n.to_bytes(2, "big") + b"\0\0\0\0" + q[12:end] + rr * n
        return r if len(r) <= most else q[:2] + b"\x83\x80\0\1\0\0\0\0\0\0" + q[12:end]

    def udp(self, s):
        while True:
            q, who = s.recvfrom(4096)
            self.seen.append(who[0])
            s.sendto(self.reply(q, 512), who)

    def tcp(self, s):
        while True:
            c, who = s.accept()
            self.seen.append(who[0])
            q = c.recv(4096)[2:]
            r = self.reply(q, 65535)
            c.sendall(len(r).to_bytes(2, "big") + r)
            c.close()


def lookup(ns, server, name="www.example.com", tcp=False, timeout=3):
    """向 server 查询，返回 (地址的集合, 是否截断)；没有回答时返回 None。"""
    q = b"\x12\x34\1\0\0\1\0\0\0\0\0\0" + b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\0\0\1\0\1"
    s = ns.socket(socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.connect((server, 53))
        s.send(len(q).to_bytes(2, "big") + q if tcp else q)
        r = s.recv(4096)
        while tcp and len(r) < 2 + int.from_bytes(r[:2], "big"):
            r += s.recv(4096)
    except OSError:
        return None
    finally:
        s.close()
    r = r[2:] if tcp else r
    eq(r[:2], q[:2], "DNS 应答的编号")
    n = int.from_bytes(r[6:8], "big")
    return {socket.inet_ntoa(r[len(q) + 16 * i + 12 :][:4]) for i in range(n)}, bool(r[2] & 2)


def ask(ns, at, timeout=2, src=None):
    """连到 Echo，返回对方看到的来源地址；连不上返回 None。src 为指定的来源地址。"""
    s = ns.socket(socket.AF_INET6 if ":" in at[0] else socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        if src:
            s.bind((src, 0))
        s.connect(at)
        return s.recv(99).decode() or None
    except OSError:
        return None
    finally:
        s.close()


class Flow:
    """一条持续的 TCP 流，检查内容、中断时长和速率。kbps 为 0 时尽力发送。"""

    def __init__(self, a, b, port=9000, mbps=0):
        self.srv = b.ns.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("0.0.0.0", port))
        self.srv.listen(1)
        self.c = a.ns.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.c.settimeout(20)
        self.c.connect((b.addr(), port))
        self.s, _ = self.srv.accept()
        self.got, self.gap, self.err, self.stop, self.marks = 0, 0.0, None, False, []
        self.mbps = mbps
        self.start = time.monotonic()
        self.t = [threading.Thread(target=f, daemon=True) for f in (self.tx, self.rx)]
        for t in self.t:
            t.start()

    def tx(self):
        block, sent = bytes(range(256)) * 32, 0
        try:
            while not self.stop:
                self.c.sendall(block)
                sent += len(block)
                if self.mbps:
                    ahead = sent * 8 / self.mbps / 1e6 - (time.monotonic() - self.start)
                    if ahead > 0:
                        time.sleep(ahead)
            self.c.shutdown(socket.SHUT_WR)
        except OSError as e:
            self.err = e

    def rx(self):
        last = time.monotonic()
        try:
            while True:
                d = self.s.recv(1 << 16)
                t = time.monotonic()
                self.gap = max(self.gap, t - last)
                self.marks.append((t, self.got))
                last = t
                if not d:
                    return
                if d[0] != self.got % 256:
                    self.err = "内容错位"
                self.got += len(d)
        except OSError as e:
            self.err = e

    def finish(self):
        self.stop = True
        for t in self.t:
            t.join(20)
        check(self.err is None, f"连接出错：{self.err}")
        return self

    def rate(self, seconds):
        """最近几秒的平均速率，Mbps。"""
        now = time.monotonic()
        old = next((g for t, g in self.marks if t >= now - seconds), self.got)
        return (self.got - old) * 8 / seconds / 1e6


def mesh(f, name=None, v6=V6):
    """登记一项检查。f 的参数：say 输出一行结果，lab、net 为拓扑，m 为 Mesh。v6 为假时各站点只有 IPv4。"""

    def run(say):
        with Lab() as lab, Mesh(lab) as m:
            try:
                f(say, lab, lab.inet(v6), m)
            except BaseException:
                for s in [m.ctl, *m.members.values()]:
                    if s:
                        print(f"---- {s.name}\n{s.log.read_text()[-6000:]}", file=sys.stderr)
                        if s is not m.ctl and s.proc.poll() is None:
                            print(s.wwg("status", ok=False).stdout, file=sys.stderr)
                            for x in s.status().get("members", []):
                                for p in (x["link"] or {}).get("paths", []):
                                    print(" ", x["name"], *(f"{k}={v}" for k, v in p.items()), file=sys.stderr)
                raise

    TESTS[name or f.__name__] = run
    return f


def code_in(out):
    """wwg listen 输出里的加入码。"""
    return next(line.split()[-1] for line in out.splitlines() if "wwg connect wwg1-" in line)


@mesh
def direct(say, lab, net, m):
    """双端直连：一端监听，一端发起，没有控制器。"""
    a, out = m.direct(net.site("a").hosts[0], "a", "listen")
    check("没有找到能从外网" not in out, out)
    t = time.monotonic()
    b, seen = m.direct(net.site("b", nat=3).hosts[0], "b", "connect", code_in(out))
    check("已加入网络" in seen, seen)
    b.reach(a)
    a.reach(b)
    first = time.monotonic() - t
    check("监听端    本机" in a.wwg("status") and "监听端    a  直连" in b.wwg("status"), a.wwg("status") + b.wwg("status"))
    # 再接一台：后台服务已经在运行，只给一张新的加入码；两台发起端之间打洞直连
    c = m.member(net.site("c", nat=3).hosts[0], "c")
    c.wwg("connect", code_in(a.wwg("listen")), "--name", "c")
    b.reach(c)
    until("两台发起端之间直连", lambda: b.ping(c, count=1)[0] and not (b.path(c) or {"relay": True})["relay"])
    # 一次性的加入码不能再用
    d = m.member(net.site("d").hosts[0], "d")
    r = d.wwg("connect", code_in(out), "--name", "d", ok=False)
    check(r.returncode and "一次性" in r.stderr, r.stderr)
    # 监听端重启、被强制结束，发起端自己连回来，地址不变
    was, back = (a.addr(), b.addr()), []
    for sig in (15, 9):
        a.stop(sig)
        a.start()
        t = time.monotonic()
        until("监听端回来之后又通了", lambda: b.ping(was[0], count=1, wait=1)[0], 40)
        back.append(time.monotonic() - t)
    b.stop()
    b.start()
    b.reach(a)
    eq((a.addr(), b.addr()), was, "重启之后的地址")
    # 宣告的内网不必批准，用的一方选了就能用
    b.wwg("offer", "--route", "10.99.0.0/24")
    until("看到 b 的内网", lambda: a.peer("b")["routes"] == ["10.99.0.0/24"])
    # 移出一台；监听端离开，网络解散
    a.wwg("kick", "c")
    until("c 得知被移出", lambda: "已被移出" in c.status()["state"])
    check(a.wwg("kick", "a", ok=False).returncode, "监听端不能移出自己")
    a.wwg("leave")
    until("b 得知网络解散", lambda: "已被移出" in b.status()["state"])
    check(not (a.dir / "state/listen.json").exists() and not a.status()["joined"], "监听端的状态已删除")
    say(f"加入并连通 {first:.1f} s；监听端重启后 {back[0]:.1f} s、被强制结束后 {back[1]:.1f} s 恢复；第二台、移出、解散都正常")


@mesh
def direct_nat(say, lab, net, m):
    """监听端在 NAT 后面、没有公网地址：先提示，写明 --host 之后可用；TCP 和 TLS 也能监听。"""
    s = net.site("a", nat=3)
    a, out = m.direct(s.hosts[0], "a", "listen", "--port", 7000, "--tcp", 7001, "--tls", 7002)
    check("没有找到能从外网" in out and "UDP 7000、TCP 7001、TCP（TLS） 7002" in out, out)
    out = a.wwg("listen", "--host", s.public4)
    check("没有找到能从外网" not in out, out)
    s.forward("tcp", 7001)
    far = net.site("b", nat=3)
    far.block_udp()
    b, seen = m.direct(far.hosts[0], "b", "connect", code_in(out))
    check("已加入网络" in seen, seen)
    b.reach(a)
    eq(b.path(a)["kind"], "tcp", "走的承载")
    say(f"只能走 {b.path(a)['kind']} 时也连上了")


@mesh
def approve(say, lab, net, m):
    """需要批准的加入流程，改名，移除。"""
    c = m.control(net.site("ctl").hosts[0])
    a = m.join(net.site("a", nat=3).hosts[0], "alpha")
    b = m.member(net.site("b", nat=3).hosts[0], "beta")
    out = b.wwg("join", c.code(), "--name", "beta")
    check("等待管理员" in out, out)
    check("beta" in c.wwg("pending"), "应有等待批准的设备")
    c.wwg("approve", "beta")
    until("beta 入网", lambda: b.status().get("me"))
    say("批准后入网；首次连通", f"{a.reach(b):.2f} s")
    c.wwg("rename", "beta", "gamma")
    until("改名传到对方", lambda: a.peer("gamma"))
    ip = b.addr()
    c.wwg("kick", "gamma")
    until("被移除的一方知道", lambda: not b.status()["joined"])
    until("其他成员知道", lambda: not a.peer("gamma"))
    eq(a.ping(ip, count=2, wait=1)[0], 0, "移除后仍能连通")
    # 一次性的加入码，别的设备不能再用。
    code = c.code("--auto", "--once")
    b.wwg("join", code, "--name", "beta")
    d = m.member(net.site("d", nat=3).hosts[0], "delta")
    r = d.wwg("join", code, "--name", "delta", ok=False)
    say("一次性加入码第二次使用：", r.stderr.strip() or r.stdout.strip())
    check(r.returncode, "一次性加入码用了两次")


@mesh
def idle(say, lab, net, m):
    """空闲时不占处理器：没有加入的、等待批准的、被移出的、已加入的，控制器、中继，以及刚跑过满速的双端直连。"""
    c = m.control(net.site("ctl").hosts[0], tcp=8443)
    sites = {n: net.site(n, nat=3).hosts[0] for n in ("new", "wait", "out", "left", "a", "b")}
    m.join(net.site("r").hosts[0], "r", role="relay")
    a, b, out, left = (m.join(sites[n], n) for n in ("a", "b", "out", "left"))
    m.member(sites["new"], "new")
    m.member(sites["wait"], "wait").wwg("join", c.code(), "--name", "wait")
    for x in (b, out, left):
        a.reach(x)
    p, code = m.direct(net.site("p").hosts[0], "p", "listen")
    q, _ = m.direct(net.site("q", nat=3).hosts[0], "q", "connect", code_in(code))
    q.reach(p)
    was = [x.usage()[0] for x in (p, q)]
    for x, y in ((p, q), (q, p)):
        f = Flow(x, y)
        time.sleep(2)
        f.finish()
    top = [x.usage()[0] for x in (p, q)]
    c.wwg("kick", "out")
    left.wwg("leave")
    until("被移除的一方知道", lambda: not out.status()["joined"])
    time.sleep(14)  # 直连、MTU 探测等收尾工作；满速用过的内存也在这期间归还
    everyone = [c, *m.members.values()]
    first = [x.effort() for x in everyone]
    time.sleep(10)
    use = {x.name: [(q - p) / 10 for p, q in zip(f, x.effort())] for x, f in zip(everyone, first)}
    say("，".join(f"{n} {1e3 * cpu:.1f} ms/s、醒来 {wakes:.0f} 次/s" for n, (cpu, wakes) in use.items()))
    now = [x.usage()[0] for x in (p, q)]
    say("满速前、满速时、空闲后的内存", *(f"{a >> 10}/{b >> 10}/{c >> 10} MB" for a, b, c in zip(was, top, now)))
    eq([n for n, (cpu, wakes) in use.items() if cpu > 0.005 or wakes > 10], [], "空闲时仍在忙的")
    check(all(b < a + 6000 for a, b in zip(was, now)), "满速用过的内存没有归还")


KIND = {None: "open", 1: "cone", 3: "cone", 4: "symmetric"}


def nat_pair(x, y, relay=False):
    def f(say, lab, net, m):
        m.control(net.site("ctl", link=dict(rate=1000, delay=10)).hosts[0])
        a = m.join(net.site("a", nat=x, link=dict(rate=300, delay=5)).hosts[0], "a")
        b = m.join(net.site("b", nat=y, link=dict(rate=300, delay=5)).hosts[0], "b")
        until("测出 NAT 类型", lambda: a.status()["nat"] != "unknown" and b.status()["nat"] != "unknown")
        eq((a.status()["nat"], b.status()["nat"]), (KIND[x], KIND[y]), "NAT 类型")
        until("a 知道 b", lambda: a.peer(b))
        t = time.monotonic()
        first = a.ping(b, count=1, wait=10)[1]
        check(first, "10 秒内没有连通")
        if relay:
            time.sleep(3)
            check(a.path(b)["relay"], "双方都是随机端口的 NAT4，应走中继")
        else:
            until("直连", lambda: (p := a.path(b)) and not p["relay"], 25)
        how = "走中继" if relay else f"{time.monotonic() - t:.1f} s 时直连"
        say(f"第一个包往返 {first:.0f} ms，{how}，此后往返 {a.ping(b, 5)[1]:.1f} ms")
        eq(b.ping(a, 20, 0.05)[0], 20, "ping 个数")

    # 双方都有 IPv6 时会直接走 IPv6，看不出 NAT 的影响。
    mesh(f, f"nat{x or 0}{y or 0}", v6=False)


for x, y in ((None, 3), (1, 4), (3, 3), (3, 4), (None, 4)):
    nat_pair(x, y)
nat_pair(4, 4, relay=True)


@mesh
def ipv6(say, lab, net, m):
    """双方的 IPv4 都是随机端口的 NAT4，但都有 IPv6：应当经 IPv6 直连。"""
    if not V6:
        return say("本机的内核没有 IPv6，跳过")
    m.control(net.site("ctl").hosts[0])
    a = m.join(net.site("a", nat=4, link=dict(rate=300, delay=5)).hosts[0], "a")
    b = m.join(net.site("b", nat=4, link=dict(rate=300, delay=5)).hosts[0], "b")
    t = time.monotonic() + a.reach(b)
    until("直连", lambda: a.ping(b, count=1)[0] and (p := a.path(b)) and not p["relay"], 40)
    p = a.path(b)
    check(p["to"].startswith("["), f"应走 IPv6：{p['to']}")
    say(f"{time.monotonic() - t:.1f} s 时经 IPv6 直连，往返 {a.ping(b, 5)[1]:.1f} ms")


@mesh
def exits(say, lab, net, m):
    """出口：来源地址变成出口的公网地址；出口离线时流量中断而不泄漏；自动选择。"""
    c = m.control(net.site("ctl").hosts[0])
    web = Echo(net.site("web").hosts[0])
    sa, sx, sy = net.site("a", nat=3), net.site("x", nat=3), net.site("y", nat=3)
    a, x, y = m.join(sa.hosts[0], "a"), m.join(sx.hosts[0], "x"), m.join(sy.hosts[0], "y")
    eq(ask(a.ns, web.at), sa.public4, "没有出口时的来源地址")
    for n in (x, y):
        n.wwg("offer", "--exit4")
        until("宣告出口", lambda: n.name in c.wwg("pending"))
        c.wwg("exit", "approve", n.name)
    until("成员看到出口", lambda: a.wwg("exit").count("仅 IPv4") == 2)
    a.wwg("exit", "use", "x")
    until("经 x 出去", lambda: ask(a.ns, web.at) == sx.public4)
    check(a.ping(x)[0], "用出口时仍能访问成员")
    a.wwg("exit", "use", "y")
    until("换到 y", lambda: ask(a.ns, web.at) == sy.public4)
    y.stop()
    t = time.monotonic()
    while time.monotonic() - t < 6:
        got = ask(a.ns, web.at, timeout=0.5)
        check(got in (None, sy.public4), f"出口离线后从 {got} 泄漏")
    a.wwg("exit", "use", "auto")
    until("自动选到 x", lambda: ask(a.ns, web.at, 1) == sx.public4, 40)
    a.wwg("exit", "off")
    until("不用出口", lambda: ask(a.ns, web.at) == sa.public4)
    a.wwg("exit", "use", "x")
    until("再次经 x 出去", lambda: ask(a.ns, web.at) == sx.public4)
    a.stop()
    eq(ask(a.ns, web.at), sa.public4, "退出后应还原路由")
    say("换出口、离线阻断、自动选择、退出还原都正常")


def servers(m):
    """系统正在使用的 DNS 服务器。"""
    return [w[1] for w in map(str.split, m.resolv.read_text().splitlines()) if w[:1] == ["nameserver"]]


@mesh
def exit_dns(say, lab, net, m):
    """全局出口时，域名全部由出口用它自己的 DNS 服务器解析；出口离线时查询不泄漏。"""
    c = m.control(net.site("ctl").hosts[0])
    near, far = Names(net.site("near").hosts[0], "192.0.2.1"), Names(net.site("far").hosts[0], "192.0.2.2")
    sa, sx = net.site("a", nat=3), net.site("x", nat=3)
    a, x = m.join(sa.hosts[0], "a"), m.join(sx.hosts[0], "x")
    a.resolv.write_text(f"nameserver {near.at}\n")
    x.resolv.write_text(f"nameserver 203.0.113.250\nnameserver {far.at}\n")  # 第一个没有回应
    # 出口的防火墙不放行任何主动进来的包，也不影响。
    x.ns.nft("add table inet strict", "add chain inet strict input { type filter hook input priority 0; policy drop; }", "add rule inet strict input ct state established,related accept")
    x.wwg("offer", "--exit4")
    until("宣告出口", lambda: "x" in c.wwg("pending"))
    eq(a.ping(x, count=1, wait=2)[0], 0, "防火墙应当挡住 ping")
    c.wwg("exit", "approve", "x")
    until("成员看到出口", lambda: "仅 IPv4" in a.wwg("exit"))
    a.wwg("exit", "use", "x")
    at = x.addr()
    until("系统的 DNS 改为出口", lambda: servers(a) == [at])
    t = time.monotonic()
    got = until("经出口解析", lambda: lookup(a.ns, servers(a)[0]))
    took = time.monotonic() - t
    eq(got, ({"192.0.2.2"}, False), "解析结果")
    eq((set(far.seen), near.seen), ({sx.public4}, []), "两边的 DNS 服务器看到的来访者")
    check("由 x 解析" in a.wwg("exit"), a.wwg("exit"))
    eq(lookup(a.ns, at, "big.example.com"), (set(), True), "放不下的应答")
    # 用 TCP 取完整的应答，要经过出口的防火墙。
    x.ns.nft("add rule inet strict input iifname wwg0 tcp dport 53 accept")
    eq(lookup(a.ns, at, "big.example.com", tcp=True), ({"192.0.2.2"}, False), "用 TCP 查询")
    x.stop()
    until("知道出口离线", lambda: "离线" in a.wwg("exit"))
    eq(servers(a), [at], "出口离线时的 DNS")
    eq((lookup(a.ns, servers(a)[0], timeout=1), near.seen), (None, []), "出口离线时的解析")
    a.wwg("set", "fallback=true")
    until("允许回落后改回原来的", lambda: servers(a) == [near.at])
    a.wwg("set", "fallback=false")
    until("不允许时又换掉", lambda: servers(a) == [at])
    a.wwg("exit", "off")
    until("不用出口时还原", lambda: servers(a) == [near.at])
    eq(lookup(a.ns, near.at), ({"192.0.2.1"}, False), "还原后的解析")
    say(f"经出口解析 {took * 1e3:.0f} ms（出口的第一个服务器没有回应）；截断、TCP、离线、回落、还原都正常")


@mesh
def exit_table(say, lab, net, m):
    """自定义路由表：不同的网段走不同的出口或直连，与全局出口搭配使用。"""
    c = m.control(net.site("ctl").hosts[0])
    webs = [Echo(net.site(f"web{i}").hosts[0]) for i in range(3)]
    sa, sx, sy = net.site("a", nat=3), net.site("x", nat=3), net.site("y", nat=3)
    a, x, y = m.join(sa.hosts[0], "a"), m.join(sx.hosts[0], "x"), m.join(sy.hosts[0], "y")
    for n in (x, y):
        n.wwg("offer", "--exit4")
        until("宣告出口", lambda: n.name in c.wwg("pending"))
        c.wwg("exit", "approve", n.name)
    until("成员看到出口", lambda: a.wwg("exit").count("仅 IPv4") == 2)
    was = servers(a)
    seen = lambda: [ask(a.ns, w.at, 1) for w in webs]  # noqa: E731
    away = lambda *names: [{"a": sa, "x": sx, "y": sy}[n].public4 if n else None for n in names]  # noqa: E731
    nets = [f"{w.at[0]}/32" for w in webs]
    a.wwg("exit", "add", nets[0], "--via", "x")
    a.wwg("exit", "add", nets[1], "--via", "y")
    until("各走各的", lambda: seen() == away("x", "y", "a"))
    eq(servers(a), was, "只用自定义路由表时的 DNS")
    a.wwg("exit", "use", "x")
    a.wwg("exit", "add", nets[2], "--via", "direct")
    until("与全局出口搭配", lambda: seen() == away("x", "y", "a"))
    a.wwg("exit", "rm", nets[0], nets[2])
    until("其余的走全局出口", lambda: seen() == away("x", "y", "x"))
    y.stop()
    t = time.monotonic()
    while time.monotonic() - t < 6:
        got = ask(a.ns, webs[1].at, timeout=0.5)
        check(got in (None, sy.public4), f"出口离线后从 {got} 泄漏")
    out = a.wwg("exit")
    check("经 y，出口离线，已阻断" in out, out)
    a.wwg("set", "fallback=true")
    until("允许回落后走全局出口", lambda: seen() == away("x", "x", "x"))
    for bad in (["10.0.0.0/8", "--via", "x"], ["0.0.0.0/0", "--via", "x"], ["203.0.113.0/24", "--via", "谁"], ["203.0.113.0/24", "--via", "a"], ["203.0.113.0/24"]):
        check(a.wwg("exit", "add", *bad, ok=False).returncode, f"应当拒绝 {bad}")
    # 几千个网段，例如按国家分流。
    many = "\n".join(f"{20 + i // 256}.{i % 256}.0.0/16" for i in range(5000))
    t = time.monotonic()
    r = subprocess.run([str(v) for v in (*a.exe, "exit", "add", "-", "--via", "direct", *a.args)], input=many, capture_output=True, text=True)
    check(r.returncode == 0 and "5000 个网段  直连" in a.wwg("exit"), r.stderr + a.wwg("exit"))
    took = time.monotonic() - t
    eq(seen(), away("x", "x", "x"), "加入 5,000 个网段之后")
    a.wwg("leave")
    until("离开后还原", lambda: seen() == away("a", "a", "a"))
    say(f"分流、直连例外、离线阻断、回落都正常；5,000 个网段 {took:.2f} s 生效")


@mesh
def public_ip(say, lab, net, m, tap=False):
    """双端直连时借用远端多出来的公网地址：出去、进来都以它为准，对方自己的网络不受影响，归还后还原。"""
    sr, sa = net.site("r"), net.site("a", nat=3)
    webs = net.site("web").hosts[0]
    fam = [False, True] if V6 else [False]
    host = sr.hosts[0]
    # 前一个配在远端的网卡上，后一个没有配，只是分给了远端。
    ips = {v6: [f"{sr.lan6}:{x}" if v6 else f"{sr.lan4}.{x}" for x in (77, 78)] for v6 in fam}
    dev = lab.dev("eth")
    for v6 in fam:
        host.ip(f"addr add {ips[v6][0]}/{64 if v6 else 24} dev {dev}" + (" nodad" if v6 else ""))
    every = [ip for v6 in fam for ip in ips[v6]]
    web = {v6: Echo(webs, v6=v6) for v6 in fam}
    near = {v6: Echo(sr.gw, 7778, v6) for v6 in fam}  # 远端的网关，与借出的地址在同一网段
    gate = {v6: (f"{sr.lan6}:1" if v6 else f"{sr.lan4}.1", 7778) for v6 in fam}
    own = {v6: (host.ip6 if v6 else host.ip4)[0] for v6 in fam}

    def state():
        """远端本机的地址、路由和邻居代答。链路本地地址不算：内核核对过没有重复才加上，要一两秒。"""
        out = [host.run("ip", f"-{4 + 2 * v6}", *x.split()) for v6 in fam for x in ("addr show scope global", "route show table local", "route show", "neigh show proxy", "rule show")]
        return sorted(" ".join(x.split()) for x in "\n".join(out).splitlines() if "fe80:" not in x)

    was = state()
    r, out = m.direct(host, "r", "listen")
    a = m.member(sa.hosts[0], "a")
    if tap:
        a.wwg("set", "tap=true")
        a.stop()
        a.start()
    a.wwg("connect", code_in(out), "--name", "a")
    a.reach(r)
    serve = {v6: Echo(a.ns, 8080, v6) for v6 in fam}
    there = {v6: Echo(host, 8081, v6) for v6 in fam}
    check(serve and there and near, "服务")

    no = r.wwg("offer", "--ip", own[False], ok=False)
    check(no.returncode and "本机自己上网用的地址" in no.stderr, no.stderr)
    out = a.wwg("exit", "use", "r", "--ip", ",".join(every))
    check("还不能用" in out and "没有借出" in out, out)
    until("还没有借到时不许从别处出去", lambda: ask(a.ns, web[False].at, 0.5) is None)
    out = r.wwg("offer", *(x for ip in every for x in ("--ip", ip)))
    check("可以借出了" in out, out)
    t = time.monotonic()
    until("借到了", lambda: all(x["active"] for x in a.status()["borrow"]))
    for v6 in fam:
        first, second = ips[v6]
        until("以借来的地址出去", lambda: ask(a.ns, web[v6].at) == first)
        took = time.monotonic() - t
        eq(ask(a.ns, web[v6].at, src=second), second, "指定用第二个地址出去")
        eq(ask(a.ns, gate[v6], src=second), second, "访问与它同一网段的公网邻居")
        for ip in (first, second):
            eq(ask(webs, (ip, 8080)), (webs.ip6 if v6 else webs.ip4)[0], f"外面主动连到 {ip}")
            check(ask(webs, (ip, 8081), 0.5) is None, "不该再连到远端自己")
        # 远端自己照常
        eq(ask(host, web[v6].at), own[v6], "远端自己上网")
        eq(ask(webs, (own[v6], 8081)), (webs.ip6 if v6 else webs.ip4)[0], "外面连到远端自己的地址")
    check(a.ping(r)[0] == 3 and r.ping(a)[0] == 3, "成员之间仍然通")
    got = a.ping(webs.ip4[0], count=5, size=1372, df=True)
    eq(got[0], 5, "大包")
    f = Flow(a, types.SimpleNamespace(ns=webs, addr=lambda: webs.ip4[0]))
    time.sleep(1.5)
    f.finish()
    check(ips[False][0] in a.wwg("exit") and "正在使用" in a.wwg("exit"), a.wwg("exit"))
    check("a 正在用" in r.wwg("exit"), r.wwg("exit"))
    say(f"以远端的地址出去、外面主动连进来都正常，{len(every)} 个地址；借出后 {took:.2f} s 生效")

    # 不用全局出口时，只有来源是它的流量经过远端
    a.wwg("exit", "off")
    until("归还之后照原来的路出去", lambda: ask(a.ns, web[False].at) == sa.public4)
    until("归还之后回到远端", lambda: ask(webs, (ips[False][0], 8081), 0.5))
    a.wwg("exit", "add", "--ip", ",".join(every), "--via", "r")
    for v6 in fam:
        eq(ask(a.ns, web[v6].at, src=ips[v6][0]), ips[v6][0], "以它为来源")
        eq(ask(webs, (ips[v6][0], 8080)), (webs.ip6 if v6 else webs.ip4)[0], "外面连进来")
    eq(ask(a.ns, web[False].at), sa.public4, "其余流量照旧")

    # 远端重启、被强制结束后重新启动，借用仍在；停下时一切还原
    for sig in (15, 9):
        r.stop(sig)
        if sig == 15:
            eq(state(), was, "正常停下后远端的网络")
        r.start()
        until("远端回来之后又通了", lambda: ask(webs, (ips[False][0], 8080), 0.5), 40)
    r.stop(9)
    a.stop()
    a.start()  # 另一个命名空间里的实例启动时，不能把远端的记录当作没用的删掉
    host.run(*r.exe, "clean", *r.args)
    eq(state(), was, "强制结束并清理后远端的网络")
    r.start()
    until("又通了", lambda: ask(webs, (ips[False][0], 8080), 0.5), 40)
    # 本机重启
    a.stop()
    eq(ask(a.ns, web[False].at), sa.public4, "本机停下后")
    check(every[0] not in a.ns.run("ip", "addr"), "地址应已从本机去掉")
    a.start()
    until("本机回来之后又通了", lambda: ask(a.ns, web[False].at, 0.5, every[0]) == every[0], 40)
    r.wwg("offer", "off")
    until("不再借出", lambda: ask(webs, (ips[False][0], 8081), 0.5))
    until("本机知道不能用了", lambda: every[0] not in a.ns.run("ip", "addr"))
    r.stop()
    eq(state(), was, "最后远端的网络")
    say("只借地址、重启、强制结束、归还、停止借出之后都正常，远端的网络还原")


def public_ip_tap(say, lab, net, m):
    """同上，本机用二层模式。"""
    public_ip(say, lab, net, m, tap=True)


mesh(public_ip_tap)


@mesh
def public_ip_ctl(say, lab, net, m):
    """有控制器时借用公网地址：两边都要批准，同一个地址只给一台，别的成员也能访问它。"""
    c = m.control(net.site("ctl").hosts[0])
    sr = net.site("r")
    ip = f"{sr.lan4}.77"
    web = Echo(net.site("web").hosts[0])
    r = m.join(sr.hosts[0], "r")
    a, b, x = (m.join(net.site(n, nat=3).hosts[0], n) for n in "abx")
    out = r.wwg("offer", "--ip", ip, "--exit4")
    check("等管理员批准" in out, out)
    check(f"借出 {ip}" in c.wwg("pending"), c.wwg("pending"))
    c.wwg("exit", "approve", "r")
    c.wwg("lend", "approve", "r")
    out = a.wwg("exit", "use", "r", "--ip", ip)
    check("等待管理员批准" in out, out)
    check(f"借用 {ip}" in c.wwg("pending"), c.wwg("pending"))
    c.wwg("lend", "approve", "a", ip)
    until("借到了", lambda: ask(a.ns, web.at) == ip)
    c.wwg("lend", "approve", "b", ip, ok=False)
    out = b.wwg("exit", "use", "r", "--ip", ip)
    check("a 正在用" in out, out)
    serve = Echo(a.ns, 8080)
    # 不借地址的成员照常用这个出口，也能访问被借走的地址
    x.wwg("exit", "use", "r")
    until("普通出口", lambda: ask(x.ns, web.at) == sr.public4)
    check(serve and ask(x.ns, (ip, 8080)), "同一出口的成员访问被借走的地址")
    check(ask(sr.hosts[0], (ip, 8080)), "出借者访问被借走的地址")
    a.wwg("exit", "off")
    c.wwg("lend", "approve", "b", ip)
    until("轮到 b", lambda: ask(b.ns, web.at) == ip)
    c.wwg("lend", "revoke", "b", ip)
    until("撤销之后不通，也不换成出口自己的地址", lambda: ask(b.ns, web.at, 0.5) is None)
    time.sleep(1)
    eq(ask(b.ns, web.at, 0.5), None, "撤销之后不该换成出口自己的地址")
    c.wwg("kick", "b")
    say("批准、独占、归还后转给下一台、撤销都正常")


@mesh
def lans(say, lab, net, m):
    """接入特定内网：只有选了的成员能到。"""
    c = m.control(net.site("ctl").hosts[0])
    office = net.site("office", nat=3, hosts=2, lan="10.77.0.0/24")
    a = m.join(net.site("a", nat=3).hosts[0], "a")
    g = m.join(office.hosts[0], "gate")
    printer = office.hosts[1].ip4[0]
    g.wwg("offer", "--route", "10.77.0.0/24")
    until("宣告内网", lambda: "10.77.0.0/24" in c.wwg("pending"))
    c.wwg("route", "approve", "gate")
    until("成员看到内网", lambda: "10.77.0.0/24" in a.wwg("lan"))
    eq(a.ping(printer, count=2, wait=1)[0], 0, "没有选择内网时不应能到")
    a.wwg("lan", "use", "gate")
    a.reach(printer)
    a.wwg("lan", "drop", "gate")
    until("不再接入", lambda: a.ping(printer, count=1, wait=1)[0] == 0)
    c.wwg("route", "revoke", "gate", "10.77.0.0/24")
    until("撤销传到成员", lambda: "10.77" not in a.wwg("lan"))
    say("宣告、批准、接入、退出、撤销都正常")


@mesh
def blocked(say, lab, net, m):
    """封锁 UDP：自动改走 TCP 或 TLS，进行中的连接不断；解封后自动换回 UDP。"""
    m.control(net.site("ctl").hosts[0], tcp=8443, tls=443)
    sa = net.site("a", nat=3, link=dict(rate=100, delay=10))
    a = m.join(sa.hosts[0], "a")
    b = m.join(net.site("b", nat=3, link=dict(rate=100, delay=10)).hosts[0], "b")
    a.reach(b)
    until("直连", lambda: not a.path(b)["relay"])
    f = Flow(a, b, mbps=20)
    time.sleep(2)
    f.gap = 0
    sa.block_udp()
    until("改走 TCP 类承载", lambda: (p := a.path(b)) and (p["relay"] or p["kind"] != "udp"), 20)
    time.sleep(4)
    how, gap1, f.gap = a.path(b), f.gap, 0
    check(f.rate(1) > 10, f"切换后速率只有 {f.rate(1):.1f} Mbps")
    sa.block_udp(False)
    until("换回 UDP 直连", lambda: (p := a.path(b)) and not p["relay"] and p["kind"] == "udp", 60)
    time.sleep(2)
    f.finish()
    say(f"封锁后走 {how['kind']}（{'中继' if how['relay'] else '直连'}），TCP 流最长停顿 {gap1 * 1e3:.0f} ms；换回时 {f.gap * 1e3:.0f} ms")


@mesh
def one_way(say, lab, net, m):
    """只有一个方向的 UDP 不通：能收到，却发不出去。不能因为还收得到包，就以为线路是好的。"""
    m.control(net.site("ctl").hosts[0], tcp=8443, tls=443)
    line = dict(rate=100, delay=10)
    sa = net.site("a", nat=3, link=line)
    a = m.join(sa.hosts[0], "a")
    b = m.join(net.site("b", nat=3, link=line).hosts[0], "b")
    a.reach(b)
    direct = lambda: (p := a.path(b)) and not p["relay"] and p["kind"] == "udp"
    until("直连", direct)
    out = []
    for src, dst in ((a, b), (b, a)):
        f = Flow(src, dst, mbps=20)
        time.sleep(2)
        f.gap = 0
        sa.block_udp(out=True)
        time.sleep(4)
        gap, f.gap = f.gap, 0
        check(gap < 1.5 and f.rate(1) > 10, f"{src.name} 到 {dst.name} 停顿 {gap:.1f} s，之后速率 {f.rate(1):.1f} Mbps")
        out.append(f"{src.name} 到 {dst.name} 最长停顿 {gap * 1e3:.0f} ms")
        sa.block_udp(False)
        until("换回 UDP 直连", direct, 60)
        f.finish()
    say(f"封锁 a 发出的 UDP：{'，'.join(out)}")


@mesh
def no_udp(say, lab, net, m):
    """一开始就没有 UDP，也能入网和通信。"""
    m.control(net.site("ctl").hosts[0], tcp=8443, tls=443)
    s = net.site("a", nat=3)
    s.block_udp()
    t = time.monotonic()
    a = m.join(s.hosts[0], "a")
    took = time.monotonic() - t
    b = m.join(net.site("b", nat=3).hosts[0], "b")
    first = a.reach(b)
    say(f"入网 {took:.1f} s，首次连通 {first:.1f} s，走 {a.path(b)['kind']}，控制器走 {a.status()['control']['link']['paths'][0]['kind']}")
    b.wwg("carrier", "allow", "tcp,tls")
    b.stop()
    b.start()
    a.reach(b)
    check(all(p["kind"] != "udp" for p in b.status()["control"]["link"]["paths"]), "设为不用 UDP 后仍有 UDP 路径")


@mesh
def roam(say, lab, net, m):
    """换网络：地址变了，会话和进行中的连接不断。"""
    m.control(net.site("ctl").hosts[0])
    s = net.site("a", nat=3, link=dict(rate=100, delay=10))
    a = m.join(s.hosts[0], "a")
    b = m.join(net.site("b", nat=3, link=dict(rate=100, delay=10)).hosts[0], "b")
    a.reach(b)
    until("直连", lambda: not a.path(b)["relay"])
    f = Flow(a, b, mbps=20)
    time.sleep(2)
    f.gap, was = 0, b.path(a)
    # 换成同一内网里的另一个地址，旧映射随之失效。
    ns, old = s.hosts[0], s.hosts[0].ip4[0]
    new = old.rsplit(".", 1)[0] + ".77"
    dev, gw = lab.dev("eth"), old.rsplit(".", 1)[0] + ".1"
    ns.ip(f"addr del {old}/24 dev {dev}", f"addr add {new}/24 dev {dev}", f"route replace default via {gw}")
    s.gw.nft(f"delete table inet {lab.id}")
    s.translate()
    time.sleep(5)
    gap = f.gap
    check(f.rate(1) > 10, f"换地址后速率只有 {f.rate(1):.1f} Mbps")
    until("恢复直连", lambda: (p := b.path(a)) and not p["relay"], 20)
    f.finish()
    say(f"换地址，TCP 流最长停顿 {gap * 1e3:.0f} ms；外部端点由 {was['to']} 变为 {b.path(a)['to']}")


@mesh
def restart(say, lab, net, m):
    """成员重启、控制器停机和重启。"""
    c = m.control(net.site("ctl").hosts[0])
    a = m.join(net.site("a", nat=3).hosts[0], "a")
    b = m.join(net.site("b", nat=3).hosts[0], "b")
    a.reach(b)
    c.stop()
    time.sleep(1)
    eq(a.ping(b, 10, 0.1)[0], 10, "控制器停机时，已有的连接应照常工作")
    c.start()
    until("重新连上控制器", lambda: a.status()["control"]["link"] and b.status()["control"]["link"], 30)
    b.stop(9)
    b.start()
    t = a.reach(b)
    say(f"对端被强制结束后重启，{t:.1f} s 恢复；内存 {a.usage()[0] >> 10} MB")
    a.stop()
    r = a.ns.run("ip", "rule") + a.ns.run("ip", "route", "show", "table", "all")
    check("wwg0" not in r and "100.64" not in r, f"退出后留下了路由：{r}")


@mesh
def stale_spares(say, lab, net, m):
    """备用的承载闲置后，中间的地址转换忘了它：再满速发时不能往里面灌。"""
    m.control(net.site("ctl").hosts[0])
    sites = [net.site(n, nat=3, link=dict(rate=200, delay=10, loss=1)) for n in "ab"]
    for s in sites:
        s.gw.sysctl("net.netfilter.nf_conntrack_udp_timeout=5")  # 实际多为 30 秒；一直有来往的那条不受影响
    a, b = (m.join(s.hosts[0], n) for s, n in zip(sites, "ab"))
    a.reach(b)
    # 自己限速的 40 Mbps：没有用满，备用的只开着，没有用过。
    f, out = (x.ns.socket(socket.AF_INET, socket.SOCK_DGRAM) for x in (b, a))
    f.bind((b.addr(), 9000))
    end = time.monotonic() + 5
    while time.monotonic() < end:
        for _ in range(8):
            out.sendto(bytes(1250), (b.addr(), 9000))
        time.sleep(0.002)
    time.sleep(7)
    r = json.loads(a.wwg("test", "b", "--bulk", "3s", "--json"))
    r = r.get("report", r)
    for w in ("up", "down"):
        check(r[w]["rate"] > 90 and r[w]["rtx"] < 40, f"{w}：{r[w]['rate']} Mbps，重传 {r[w]['rtx']}%")
    say("上行 {rate:.0f} Mbps，重传 {rtx:.1f}%；".format(**r["up"]) + "下行 {rate:.0f} Mbps，重传 {rtx:.1f}%".format(**r["down"]))


@mesh
def pmtu(say, lab, net, m):
    """路径 MTU 黑洞：大包照样能通。"""
    m.control(net.site("ctl").hosts[0])
    s = net.site("a", nat=3)
    a = m.join(s.hosts[0], "a")
    b = m.join(net.site("b", nat=3).hosts[0], "b")
    s.mtu(1380, blackhole=True)
    a.reach(b)
    t = time.monotonic()
    f = Flow(a, b, mbps=50)
    time.sleep(4)
    check(f.rate(1) > 30, f"黑洞下速率只有 {f.rate(1):.1f} Mbps")
    f.finish()
    until("探测出新的 MTU", lambda: a.path(b)["mtu"] <= 1380, 20)
    say(f"路径 MTU 探测为 {a.path(b)['mtu']}，用时不超过 {time.monotonic() - t:.1f} s")


@mesh
def tap(say, lab, net, m):
    """二层模式：不广播 ARP，由本机代答。"""
    m.control(net.site("ctl").hosts[0])
    ns = [net.site(n, nat=3).hosts[0] for n in "ab"]
    a, b = (m.member(h, n) for h, n in zip(ns, "ab"))
    for x in (a, b):
        x.wwg("set", "tap=true")
        x.stop()
        x.start()
        x.wwg("join", m.ctl.code("--auto"), "--name", x.name)
    a.reach(b)
    eq(a.ping(b, 20, 0.05)[0], 20, "ping 个数")
    eq(b.ping(a, 20, 0.05, size=1372)[0], 20, "大包 ping 个数")
    say("地址解析由本机代答，", a.ns.run("ip", "neigh", "show", "dev", "wwg0").strip())


def relays(say, lab, net, m):
    """独立中继：控制器不中继时，双方经它通信。"""
    c = m.control(net.site("ctl").hosts[0], "--no-relay")
    r = m.join(net.site("r").hosts[0], "r", role="relay")
    a = m.join(net.site("a", nat=4).hosts[0], "a")
    b = m.join(net.site("b", nat=4).hosts[0], "b")
    until("宣告中继", lambda: "r " in c.wwg("pending"))
    c.wwg("relay", "approve", "r")
    a.reach(b, 25)
    check(a.path(b)["relay"], "应走中继")
    f = Flow(a, b)
    time.sleep(3)
    rate = f.rate(2)
    f.finish()
    say(f"经独立中继 {rate:.0f} Mbps，中继占内存 {r.usage()[0] >> 10} MB、处理器 {r.usage()[1]:.1f} s")


mesh(relays, v6=False)  # 有 IPv6 时会改走直连


def relay_late(say, lab, net, m):
    """已经在找路时中继才批准：立即用上，不等这次握手超时。"""
    c = m.control(net.site("ctl").hosts[0], "--no-relay")
    m.join(net.site("r").hosts[0], "r", role="relay")
    a = m.join(net.site("a", nat=4).hosts[0], "a")
    b = m.join(net.site("b", nat=4).hosts[0], "b")
    until("宣告中继", lambda: "r " in c.wwg("pending"))
    until("a 看见 b", lambda: a.peer("b"))
    a.ping(b, count=2, wait=1)
    c.wwg("relay", "approve", "r")
    say(f"批准中继后 {a.reach(b, 8):.1f} s 连通")
    check(a.path(b)["relay"], "应走中继")


mesh(relay_late, v6=False)


@mesh
def console(say, lab, net, m):
    """网页控制台管着真的设备：接管已有的成员，用安装密钥加入、批准、移除，重启之后还在。"""
    c = m.control(net.site("ctl").hosts[0])
    a = m.join(net.site("a", nat=3).hosts[0], "a")
    r = Web(c.ns)("POST", "/setup", {"email": "admin@example.com", "password": "correct horse 9", "setup_code": "0000000000"}, ok=False)
    check(r[0] == 403, f"建立码不对也能建立管理员：{r}")
    web = c.console()
    check("setup" not in c.wwg("web"), "建立之后不应再给出建立码")
    until("已有的成员出现在控制台里", lambda: (web.peer("a") or {}).get("connected"))
    p = until("设备报告了自己的资料", lambda: (q := web.peer("a"))["kernel_version"] and q)
    check(p["version"] and p["os"], f"资料不全：{p}")
    # 用安装密钥加入
    group = web("POST", "/groups", {"name": "servers"})["id"]
    key = web("POST", "/setup-keys", {"name": "k", "type": "one-off", "expires_in": 86400, "usage_limit": 1, "auto_groups": [group]})["key"]
    home = net.site("b", nat=3)
    b = m.member(home.hosts[0], "b")
    b.wwg("join", key, "--name", "b")
    p = until("用安装密钥加入的设备出现在控制台里", lambda: (q := web.peer("b")) and q["connected"] and q)
    check("servers" in [g["name"] for g in p["groups"]], f"没有自动进组：{p}")
    eq(p["connection_ip"], home.public4, "控制台里的连接地址")
    first = b.reach(a, 20)
    # 需要批准的加入
    d = m.member(net.site("d", nat=3).hosts[0], "d")
    d.wwg("join", c.code(), "--name", "d")
    p = until("等待批准的设备出现在控制台里", lambda: web.peer("d"))
    check(p["approval_required"], f"应当在等待批准：{p}")
    web("PUT", f"/peers/{p['id']}", {"name": "d", "ssh_enabled": False, "login_expiration_enabled": False, "inactivity_expiration_enabled": False, "approval_required": False})
    until("批准后入网", lambda: d.status().get("me"))
    # 停用默认策略，谁也看不见谁；换成只有 servers 组可以访问 d 所在的组，其余的仍然看不见
    d.reach(a)
    policy = web("GET", "/policies")[0]
    everyone = policy["rules"][0]["sources"][0]["id"]
    rule = {"name": "r", "enabled": True, "action": "accept", "bidirectional": False, "protocol": "all"}
    web("PUT", f"/policies/{policy['id']}", {"name": "Default", "enabled": False, "rules": [{**rule, "sources": [group], "destinations": [group]}]})
    t = time.monotonic()
    until("停用策略后互相看不见", lambda: not a.peer("b") and not b.peer("a") and not d.peer("a"))
    cut = time.monotonic() - t
    check(not a.ping(b, count=2, wait=1)[0], "没有策略却还能通")
    other = web("POST", "/groups", {"name": "other", "peers": [web.peer("d")["id"]]})["id"]
    web("POST", "/policies", {"name": "p", "enabled": True, "rules": [{**rule, "sources": [group], "destinations": [other]}]})
    until("有策略的恢复连通", lambda: b.ping(d, count=1, wait=1)[0])
    check(not a.peer("b") and not a.peer("d"), "没有策略的成员也看得见")
    b.stop()
    b.start()
    until("重启之后仍按策略", lambda: b.ping(d, count=1, wait=1)[0] and not b.peer("a"))
    web("PUT", f"/policies/{policy['id']}", {"name": "Default", "enabled": True, "rules": [{**rule, "sources": [everyone], "destinations": [everyone]}]})
    b.reach(a, 20)
    # 断线、从控制台移除、从命令行移除
    d.stop()
    until("断线传到控制台", lambda: not web.peer("d")["connected"])
    web("DELETE", f"/peers/{web.peer('d')['id']}")
    until("其他成员知道", lambda: not a.peer("d"))
    c.wwg("kick", "b")
    until("命令行的移除传到控制台", lambda: not web.peer("b"))
    until("被移除的一方知道", lambda: not b.status()["joined"])
    # 重启之后，登录和成员都在；改密码以后，原来的登录作废
    c.stop()
    c.start()
    until("重启之后又连上", lambda: web.peer("a")["connected"], 30)
    new = c.wwg("web", "password", "admin@example.com").split("：")[1].split()[0]
    eq(web("GET", "/peers", ok=False)[0], 401, "改密码之后原来的登录")
    eq(web.login("correct horse 9", ok=False)[0], 401, "旧密码")
    web.login(new)
    eq(web.peer("a")["name"], "a", "用新密码登录")
    # 开着控制台、没有人看时，不多占处理器
    time.sleep(6)
    x = c.effort()
    time.sleep(6)
    cpu, wakes = ((q - p) / 6 for p, q in zip(x, c.effort()))
    check(cpu < 0.01 and wakes < 20, f"空闲时仍在忙：{1e3 * cpu:.1f} ms/s、醒来 {wakes:.0f} 次/s")
    say(f"用安装密钥加入后 {first:.1f} s 连通；停用策略 {cut:.1f} s 后断开；空闲 {1e3 * cpu:.2f} ms/s、醒来 {wakes:.1f} 次/s，内存 {c.usage()[0] >> 10} MB")


@mesh
def console_rules(say, lab, net, m):
    """策略逐包核对：协议、端口、方向、拒绝规则；改了策略，进行中的连接也立即断开。"""
    c = m.control(net.site("ctl").hosts[0])
    a, b = (m.join(net.site(n, nat=3).hosts[0], n) for n in "ab")
    web = c.console()
    a.reach(b)
    clients, servers = (web("POST", "/groups", {"name": n, "peers": [until("出现在控制台里", lambda: web.peer(x))["id"]]})["id"] for n, x in (("clients", "a"), ("servers", "b")))
    for host in (a.ns, b.ns):
        for port in (8001, 8002, 8101):
            Echo(host, port)
            if V6:
                Echo(host, port, v6=True)

    def opens(x, y):
        got = [[p for p in (8001, 8002, 8101) if ask(x.ns, (y.addr(v6), p), 0.7)] for v6 in ([False, True] if V6 else [False])]
        return got[0] if all(g == got[0] for g in got) else got  # 两族地址应当一样

    first = web("GET", "/policies")[0]["id"]

    def policy(*rules):
        base = {"enabled": True, "bidirectional": False, "action": "accept", "sources": [clients], "destinations": [servers]}
        web("PUT", f"/policies/{first}", {"name": "p", "enabled": True, "rules": [{"name": str(i), **base, **r} for i, r in enumerate(rules)]})

    policy({"protocol": "tcp", "port_ranges": [{"start": 8001, "end": 8001}, {"start": 8100, "end": 8200}]})
    until("端口按策略放行", lambda: opens(a, b) == [8001, 8101], 5)
    check(not a.ping(b, count=2, wait=1)[0], "只放行 TCP，却能 ping 通")
    eq(opens(b, a), [], "反方向能连的端口")
    policy({"protocol": "icmp"})
    until("只放行 ICMP", lambda: a.ping(b, count=1, wait=1)[0] and not opens(a, b), 5)
    check(not b.ping(a, count=2, wait=1)[0], "反方向能 ping 通")
    policy({"protocol": "all"}, {"protocol": "tcp", "action": "drop", "ports": ["8002"]})
    until("拒绝先于允许", lambda: opens(a, b) == [8001, 8101], 5)
    check(a.ping(b, count=1, wait=1)[0], "拒绝了一个端口，其他的也不通了")
    # 进行中的连接：与它无关的改动不影响，收回之后立即停下
    f = Flow(a, b, mbps=20)
    time.sleep(1)
    f.gap = 0
    policy({"protocol": "tcp"})
    time.sleep(1.5)
    check(f.gap < 0.3, f"改动无关的策略，连接停了 {f.gap:.2f} s")
    policy({"protocol": "tcp", "ports": ["8001"]})
    t = time.monotonic()
    time.sleep(2)
    last = f.marks[-1][0] - t
    check(last < 0.5, f"收回之后连接还走了 {last:.2f} s")
    policy({"protocol": "tcp"})
    until("重新允许之后接着走", lambda: f.rate(1) > 5, 10)
    f.finish()
    say(f"协议、端口、方向都按策略；收回之后进行中的连接 {max(last, 0) * 1e3:.0f} ms 内停下")


@mesh
def console_lan(say, lab, net, m):
    """启用控制台之前批准过的内网，建立管理员之后不中断。"""
    c = m.control(net.site("ctl").hosts[0])
    office = net.site("office", nat=3, hosts=2, lan="10.77.0.0/24")
    a, g = m.join(net.site("a", nat=3).hosts[0], "a"), m.join(office.hosts[0], "gate")
    printer = office.hosts[1].ip4[0]
    g.wwg("offer", "--route", "10.77.0.0/24")
    until("宣告内网", lambda: "10.77.0.0/24" in c.wwg("pending"))
    c.wwg("route", "approve", "gate")
    until("成员看到内网", lambda: "10.77.0.0/24" in a.wwg("lan"))
    a.wwg("lan", "use", "gate")
    a.reach(printer)
    web = c.console()
    got, _ = a.ping(printer, count=20, interval=0.2, wait=1)
    check(got >= 19, f"建立管理员之后中断过：20 个包只回来 {got} 个")
    eq([n["name"] for n in web("GET", "/networks")], ["gate 的内网"], "带进来的网络")
    r = c.wwg("route", "approve", "gate", ok=False)
    check(r.returncode and "网页" in r.stderr, f"再在命令行里批准，应当说明不起作用：{r}")
    # 内网照网页里的策略：停用就断，只开一个端口就只通一个
    for port in (631, 9100):
        Echo(office.hosts[1], port)
    p = next(p for p in web("GET", "/policies") if p["name"] == "访问内网")
    rule = {**p["rules"][0], "sources": [g["id"] for g in p["rules"][0]["sources"]], "destinations": [g["id"] for g in p["rules"][0]["destinations"]]}
    web("PUT", f"/policies/{p['id']}", {"name": p["name"], "enabled": False, "rules": [rule]})
    until("停用策略后去不了内网", lambda: not a.ping(printer, count=1, wait=1)[0], 5)
    web("PUT", f"/policies/{p['id']}", {"name": p["name"], "enabled": True, "rules": [{**rule, "protocol": "tcp", "ports": ["631"]}]})
    until("只通打印端口", lambda: ask(a.ns, (printer, 631), 1), 5)
    check(not ask(a.ns, (printer, 9100), 1) and not a.ping(printer, count=1, wait=1)[0], "没有放行的端口也通")
    a.reach(g)
    say("启用控制台前后一直通；停用策略就断，只放行一个端口就只通一个")


@mesh
def console_traffic(say, lab, net, m):
    """流量记录：打开以后，两端各报各的，条数、字节数、依据的策略都对；没有打开时不记。"""
    c = m.control(net.site("ctl").hosts[0])
    office = net.site("office", nat=3, hosts=2, lan="10.77.0.0/24")
    a, b, g = (m.join(h, n) for h, n in ((net.site("a", nat=3).hosts[0], "a"), (net.site("b", nat=3).hosts[0], "b"), (office.hosts[0], "gate")))
    printer = office.hosts[1].ip4[0]
    web = c.console()
    a.reach(b)
    ids = {n: until("出现在控制台里", lambda: web.peer(n))["id"] for n in ("a", "b", "gate")}
    clients, servers = (web("POST", "/groups", {"name": n, "peers": [ids[x] for x in who]})["id"] for n, who in (("clients", "a"), ("servers", ["b", "gate"])))
    web("DELETE", f"/policies/{web('GET', '/policies')[0]['id']}")
    room = web("POST", "/networks", {"name": "office"})["id"]
    web("POST", f"/networks/{room}/routers", {"peer": ids["gate"], "metric": 100, "masquerade": True, "enabled": True})
    host = web("POST", f"/networks/{room}/resources", {"name": "printer", "address": printer, "enabled": True, "groups": []})["id"]
    rule = {"name": "r", "enabled": True, "bidirectional": False, "action": "accept", "protocol": "all", "sources": [clients]}
    allow, deny, lan = (
        web("POST", "/policies", {"name": n, "enabled": True, "rules": [{**rule, **r}]})["id"]
        for n, r in (
            ("allow", {"destinations": [servers]}),
            ("deny", {"destinations": [servers], "action": "drop", "protocol": "tcp", "ports": ["8002"]}),
            ("lan", {"destinationResource": {"id": host, "type": "host"}}),
        )
    )
    for h, port in ((b.ns, 8001), (b.ns, 8002), (office.hosts[1], 631)):
        Echo(h, port)
    until("能到内网", lambda: ask(a.ns, (printer, 631), 1), 20)
    check(not a.status()["logged"] and "流量记录" not in a.wwg("status"), "没有打开就在记")
    account = web("GET", "/accounts")[0]["id"]
    extra = {"network_traffic_logs_enabled": True, "network_traffic_logs_groups": [], "network_traffic_packet_counter_enabled": True}
    web("PUT", f"/accounts/{account}", {"settings": {"extra": extra}})
    until("设备知道要记", lambda: all(x.status()["logged"] for x in (a, b, g)), 5)
    check("流量记录" in a.wwg("status"), "设备上看不出正在被记录")

    # 100 个 UDP 包，一条 TCP 流，被拦下的一次，经 gate 去内网的一次
    rx, tx = (x.ns.socket(socket.AF_INET, socket.SOCK_DGRAM) for x in (b, a))
    rx.bind(("0.0.0.0", 5000))
    for _ in range(100):
        tx.sendto(bytes(1000), (b.addr(), 5000))
        time.sleep(0.005)
    f = Flow(a, b, mbps=20)
    time.sleep(3)
    f.finish()
    check(ask(a.ns, (b.addr(), 8001), 1) and not ask(a.ns, (b.addr(), 8002), 1) and ask(a.ns, (printer, 631), 1), "没有按策略")
    f.c.close(), f.s.close()

    def rows():
        return {(r["reporter_id"], r["destination"]["address"]): r for r in web("GET", "/events/network-traffic")["data"]}

    want = [(x, f"{b.addr()}:{p}") for x in "ab" for p in (5000, 8001, 9000)] + [("b", f"{b.addr()}:8002"), ("a", f"{printer}:631"), ("gate", f"{printer}:631")]
    t = time.monotonic()
    got = until("两端都报来了", lambda: (r := rows()) and all((ids[x], at) in r for x, at in want) and r[ids["b"], f"{b.addr()}:9000"]["num_of_ends"] and r, 60)
    took = time.monotonic() - t
    row = lambda x, at, port: got[ids[x], f"{at}:{port}"]
    up, down = row("a", b.addr(), 5000), row("b", b.addr(), 5000)
    eq((up["tx_packets"], up["tx_bytes"], up["direction"], up["protocol"]), (100, 102800, "EGRESS", 17), "发出的一方记下的 UDP")
    eq((down["rx_packets"], down["rx_bytes"], down["direction"], down["source"]["name"]), (100, 102800, "INGRESS", "a"), "收到的一方记下的 UDP")
    up, down = row("a", b.addr(), 9000), row("b", b.addr(), 9000)
    for n in (up["tx_bytes"], down["rx_bytes"]):
        check(f.got < n < f.got * 1.1, f"传了 {f.got} 字节，记下的是 {n}")
    no, far, near = row("b", b.addr(), 8002), row("gate", printer, 631), row("a", printer, 631)
    check(no["num_of_drops"] and no["policy"]["id"] == deny and not no["tx_bytes"], f"被拦下的：{no}")
    eq([row("b", b.addr(), 8001)["policy"]["id"], far["policy"]["id"], near["policy"]["id"]], [allow, lan, ""], "依据的策略")
    eq([(r["source"]["name"], r["destination"]["id"], r["destination"]["type"]) for r in (far, near)], [("a", host, "HOST_RESOURCE")] * 2, "去内网的两端")
    # 关掉之后不再记
    web("PUT", f"/accounts/{account}", {"settings": {"extra": {**extra, "network_traffic_logs_enabled": False}}})
    until("设备知道不记了", lambda: not any(x.status()["logged"] for x in (a, b, g)), 5)
    say(f"两端的包数、字节数一致，TCP 实传 {f.got >> 10} KB、记下 {down['rx_bytes'] >> 10} KB；{took:.0f} s 后在控制台里看到")


@mesh
def console_checks(say, lab, net, m):
    """附加的域名标签：密钥准许才生效，在线的优先。进程检查：指定的程序在运行才放行。"""
    c = m.control(net.site("ctl").hosts[0])
    web = c.console()
    key = lambda ok: web("POST", "/setup-keys", {"name": "k", "type": "one-off", "expires_in": 86400, "auto_groups": [], "usage_limit": 1, "allow_extra_dns_labels": ok})["key"]

    def join(name, *more, ok=True):
        x = m.member(net.site(name, nat=3).hosts[0], name)
        x.wwg("join", key(ok), "--name", name, *more)
        until("出现在控制台里", lambda: web.peer(name))
        return x

    a, b, d, e = join("a"), join("b", "--label", "db", "--label", "*.web"), join("d", "--label", "DB"), join("e", "--label", "db", ok=False)
    r = a.wwg("label", "a b", ok=False)
    check(r.returncode and "不能用作域名标签" in r.stderr, f"不合法的标签：{r}")
    account = web("GET", "/accounts")[0]["settings"]
    server, suffix = str(ipaddress.ip_network(account["network_range"])[-1]), account["dns_domain"]
    find = lambda name: (lookup(a.ns, server, f"{name}.{suffix}", timeout=1) or [None])[0]
    one, two = b.addr(), d.addr()
    until("两台共用的都查得到，没有准许的不算", lambda: find("db") == {one, two}, 10)
    eq((find("x.web"), find("b"), find("none")), ({one}, {one}, set()), "其他域名")
    check("没有生效：db" in e.wwg("status") and "没有生效" not in b.wwg("status"), "没有准许的应当说明")
    eq(web.peer("b")["extra_dns_labels"], ["*.web", "db"], "控制台里的标签")
    d.stop()
    until("只剩在线的", lambda: find("db") == {one}, 30)
    b.wwg("label", "off")
    until("去掉之后", lambda: find("x.web") == set() and find("db") == {two}, 5)

    # 进程检查：只许运行着 agent 的设备访问 b
    agent = m.dir / "agent"
    shutil.copy(shutil.which("sleep"), agent)
    everyone = next(g["id"] for g in web("GET", "/groups") if g["name"] == "All")
    want = {"process_check": {"processes": [{"linux_path": str(agent)}]}}
    posture = web("POST", "/posture-checks", {"name": "agent", "description": "", "checks": want})["id"]
    first = web("GET", "/policies")[0]["id"]
    rule = {"name": "r", "enabled": True, "action": "accept", "bidirectional": False, "protocol": "all", "sources": [everyone], "destinationResource": {"id": web.peer("b")["id"], "type": "peer"}}
    a.reach(b)
    web("PUT", f"/policies/{first}", {"name": "p", "enabled": True, "source_posture_checks": [posture], "rules": [rule]})
    until("没有运行就不通", lambda: not a.ping(b, count=1, wait=1)[0], 5)
    until("设备上写明缺什么", lambda: f"要求运行 {agent}" in a.wwg("status"), 5)
    run = subprocess.Popen([agent, "600"])
    try:
        t = time.monotonic()
        until("运行起来就通", lambda: a.ping(b, count=1, wait=1)[0], 60)
        on = time.monotonic() - t
        check("要求运行" not in a.wwg("status"), "已经在运行了")
    finally:
        run.kill()
        run.wait()
    t = time.monotonic()
    until("停掉就不通", lambda: not a.ping(b, count=1, wait=1)[0], 60)
    say(f"共用的域名在一台离线后只给出另一台；程序启动 {on:.0f} s 后放行，停掉 {time.monotonic() - t:.0f} s 后断开")


@mesh
def console_certs(say, lab, net, m):
    """证书检查：设备用证书的私钥签名证明以后才放行；证书拿走就断开；重启控制器后重新证明，不受影响。"""
    c = m.control(net.site("ctl").hosts[0])
    web = c.console()
    a, b = (m.join(net.site(n, nat=3).hosts[0], n) for n in "ab")
    a.reach(b)
    pki, certs = m.dir / "pki", m.dir / "certs"
    pki.mkdir()
    certs.mkdir()

    def ssl(*args):
        r = subprocess.run(["openssl", *map(str, args)], cwd=pki, capture_output=True, text=True)
        check(r.returncode == 0, r.stderr)

    ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]
    for ca in ("root", "other"):
        ssl("req", "-x509", *ec, "-keyout", f"{ca}.key", "-out", f"{ca}.pem", "-days", 30, "-subj", f"/CN={ca}")

    def issue(name, by, ext, kind=ec):
        ssl("req", *kind, "-keyout", f"{name}.key", "-out", f"{name}.csr", "-subj", f"/CN={name}")
        (pki / f"{name}.ext").write_text(ext)
        ssl("x509", "-req", "-in", f"{name}.csr", "-CA", f"{by}.pem", "-CAkey", f"{by}.key", "-out", f"{name}.pem", "-days", 30, "-extfile", f"{name}.ext")

    issue("mid", "root", "basicConstraints=critical,CA:TRUE")
    issue("dev", "mid", "extendedKeyUsage=clientAuth", ["-newkey", "rsa:2048", "-nodes"])
    issue("wrong", "other", "extendedKeyUsage=clientAuth")

    def put(*names):
        for n in names:
            shutil.copy(pki / n, certs / n)

    a.wwg("set", f"certs={certs}")
    want = {"certificate_check": {"ca_certificates": [(pki / "root.pem").read_text()]}}
    posture = web("POST", "/posture-checks", {"name": "证书", "description": "", "checks": want})["id"]
    first = web("GET", "/policies")[0]["id"]
    ends = {k: {"id": web.peer(n)["id"], "type": "peer"} for k, n in (("sourceResource", "a"), ("destinationResource", "b"))}
    rule = {"name": "r", "enabled": True, "action": "accept", "bidirectional": False, "protocol": "all"} | ends
    web("PUT", f"/policies/{first}", {"name": "p", "enabled": True, "source_posture_checks": [posture], "rules": [rule]})
    until("没有证书就不通", lambda: not a.ping(b, count=1, wait=1)[0], 5)
    until("设备上写明", lambda: f"要求出示证书，{certs}" in a.wwg("status"), 5)
    put("wrong.pem", "wrong.key", "dev.pem", "mid.pem")  # 别家签发的；自己的那张还没有私钥
    time.sleep(45)
    check(not a.ping(b, count=1, wait=1)[0], "没有私钥也放行了")
    t = time.monotonic()
    put("dev.key")
    until("有了证书就通", lambda: a.ping(b, count=1, wait=1)[0], 60)
    on = time.monotonic() - t
    check("要求出示证书" not in a.wwg("status"), "已经有证书了")

    # 换了控制器进程，随机数也换了：设备重新证明，这期间不断开。
    c.stop()
    c.start()
    until("设备连回控制器", lambda: web.peer("a")["connected"], 60)
    got = a.ping(b, count=50, interval=0.2, wait=1)[0]
    check(got == 50, f"重启控制器以后断过：50 个只收到 {got} 个")
    (certs / "dev.key").unlink()
    t = time.monotonic()
    until("拿走私钥就不通", lambda: not a.ping(b, count=1, wait=1)[0], 60)
    say(f"放好证书 {on:.0f} s 后放行，拿走私钥 {time.monotonic() - t:.0f} s 后断开；重启控制器不受影响")


@mesh
def console_notify(say, lab, net, m):
    """通知和事件外发：设备等待批准时立刻发出；对方停着、控制器重启之后接着送，不少也不重。"""
    c = m.control(net.site("ctl").hosts[0])
    web, sink = c.console(), Sink(c.ns)
    m.join(net.site("a", nat=3).hosts[0], "a")
    hook = {"type": "webhook", "target": {"url": sink.url, "headers": {"X-Key": "k"}}, "event_types": ["wwg.peer.pending"], "enabled": True}
    web("POST", "/integrations/notifications/channels", hook)
    d = m.member(net.site("d", nat=3).hosts[0], "d")
    code = c.code()
    t = time.monotonic()
    d.wwg("join", code, "--name", "d")
    key, v = sink.next()
    took = time.monotonic() - t
    check(key == "k" and v["message"] == "设备等待批准：d", f"通知不对：{v}")
    eq(v["target_id"], web.peer("d")["id"], "通知里的设备")

    web("POST", "/event-streaming", {"platform": "generic_http", "config": {"url": sink.url}, "enabled": True})
    while sink.next()[1]["code"] != "integration.create":
        pass
    sink.close()
    names = [f"g{i}" for i in range(5)]
    for x in names[:3]:
        web("POST", "/groups", {"name": x})
    c.stop()
    c.start()
    until("控制台回来了", lambda: web.peer("a"))
    for x in names[3:]:
        web("POST", "/groups", {"name": x})
    t, sink, got = time.monotonic(), Sink(c.ns), []
    while len(got) < len(names):
        v = sink.next(60)[1]
        got += [v["meta"]["name"]] if v["code"] == "group.add" else []
    eq(got, names, "重启前后的事件")
    check(sink.all.empty(), "多送了")
    say(f"设备提出加入后 {took:.1f} s 收到通知；接收方停着时重启控制器，它回来后 {time.monotonic() - t:.0f} s 补齐，次序不变")


@mesh
def console_jobs(say, lab, net, m):
    """诊断资料：设备允许了才能要；经控制连接交到控制台；要求隐去的内容在设备上就换掉。"""
    c = m.control(net.site("ctl").hosts[0])
    web = c.console()
    sites = [net.site(n, nat=3) for n in "ab"]
    a, b = (m.join(s.hosts[0], n) for s, n in zip(sites, "ab"))
    a.reach(b)
    peer = until("设备出现在控制台里", lambda: web.peer("a"))["id"]

    def order(minutes=0, level=None):
        p = {"bundle_for": minutes > 0, "bundle_for_time": max(minutes, 1), "log_file_count": 1, "anonymize": level is not None}
        return {"workload": {"type": "bundle", "parameters": p | ({"anonymize_level": level} if level else {})}}

    def fetch(job, wait=20):
        done = until("交来", lambda: (j := web("GET", f"/peers/{peer}/jobs/{job['id']}"))["status"] != "pending" and j, wait)
        eq((done["status"], done.get("failed_reason")), ("succeeded", None), "结果")
        return zipfile.ZipFile(io.BytesIO(web.raw("GET", f"/wwg/jobs/{done['workload']['result']['upload_key']}/bundle")[1]))

    code, r = web("POST", f"/peers/{peer}/jobs", order(), ok=False)
    check(code == 412 and "remote_jobs=true" in r["message"], f"没有允许却答了 {code} {r}")
    a.wwg("set", "remote_jobs=true")
    until("控制台知道允许了", lambda: web.peer("a")["local_flags"]["remote_jobs_allowed"], 10)
    t = time.monotonic()
    z = fetch(web("POST", f"/peers/{peer}/jobs", order()))
    took = time.monotonic() - t
    eq(z.testzip(), None, "压缩包完好")
    status = json.loads(z.read("status.json"))
    eq((status["state"], [x["name"] for x in status["members"]]), (a.status()["state"], ["b"]), "状态")
    links = json.loads(z.read("links.jsonl"))["links"]
    check([x["name"] for x in links] == ["b"] and links[0]["up"], f"线路：{links}")
    system = z.read("system.txt").decode()
    check(a.addr() in system and "## nft list ruleset" in system, "系统网络的情况")
    check("控制台要求收集诊断资料" in z.read("wwg.log").decode(), "日志")
    check(json.loads(z.read("prefs.json"))["remote_jobs"] and json.loads(z.read("view.json"))["rules"], "设置和策略")
    # 身份文件里的任何一段都不能出现。
    state = " ".join(p.read_text(errors="ignore") for p in a.dir.rglob("*") if p.is_file())
    keys = [x for x in re.findall(r"[A-Za-z0-9+/]{40,}", state) if not re.fullmatch("[0-9a-f]{64}", x)]
    text = "".join(z.read(n).decode() for n in z.namelist())
    check(keys and not any(k in text for k in keys), "里面有密钥")

    # 先记录一分钟，再隐去全部地址
    job = web("POST", f"/peers/{peer}/jobs", order(1, "strict"))
    code, _ = web("POST", f"/peers/{peer}/jobs", order(), ok=False)
    eq(code, 409, "同时只能有一次")
    r = a.wwg("debug", str(m.dir / "x.zip"), ok=False)
    check(r.returncode and "正在收集" in r.stderr and not (m.dir / "x.zip").exists(), f"本机同时收集：{r}")
    z = fetch(job, 80)
    text = "".join(z.read(n).decode() for n in z.namelist())
    hidden = [a.addr(), b.addr(), *m.ctl.ns.ip4, *(x for s in sites for x in (s.public4, *s.hosts[0].ip4))]
    check(not any(x in text for x in hidden), f"地址没有隐去：{[x for x in hidden if x in text]}")
    check(len(z.read("links.jsonl").splitlines()) >= 12 and "trace.log" in z.namelist(), f"记录的过程：{z.namelist()}")

    # 本机自己收集
    a.wwg("debug", str(m.dir / "a.zip"), "--hide")
    eq(zipfile.ZipFile(m.dir / "a.zip").testzip(), None, "本机生成的压缩包")
    a.wwg("set", "remote_jobs=false")
    until("控制台知道不允许了", lambda: not web.peer("a")["local_flags"]["remote_jobs_allowed"], 10)
    eq(web("POST", f"/peers/{peer}/jobs", order(), ok=False)[0], 412, "收回之后")
    say(f"立即收集 {took:.1f} s 交到，{len(z.namelist())} 个文件；没有允许、收回之后都拒绝")


@mesh
def console_full(say, lab, net, m):
    """磁盘写满时，控制台里的移除要报错，设备仍是成员；腾出空间后再做就成功。"""
    c = m.control(net.site("ctl").hosts[0], disk="2m")
    a, b = (m.join(net.site(n, nat=3).hosts[0], n) for n in "ab")
    web = c.console()
    a.reach(b)
    peer = until("成员出现在控制台里", lambda: web.peer("b"))["id"]
    big = m.disk / "big"
    with open(big, "wb", 0) as f, contextlib.suppress(OSError):
        while f.write(bytes(4096)):
            pass
    code, r = web("DELETE", f"/peers/{peer}", ok=False)
    check(code >= 400 and "没有生效" in r["message"], f"写不进盘却答了 {code} {r}")
    check(web.peer("b"), "没有移除成功的设备不见了")
    until("仍然连通", lambda: a.ping(b, count=1, wait=1)[0], 30)
    r = web("POST", "/groups", {"name": "g"}, ok=False)
    check(r[0] >= 500 and "g" not in [g["name"] for g in web("GET", "/groups")], f"写不进盘却建立了群组：{r}")
    big.unlink()
    web("DELETE", f"/peers/{peer}")
    until("腾出空间后移除成功", lambda: not a.peer("b") and not b.status()["joined"], 30)
    say("写满时报错并保持原样，腾出空间后移除成功")


def getent(m, name, v6=False):
    """照系统的设置解析，返回地址的集合；没有时为空。"""
    r = subprocess.run(["ip", "netns", "exec", m.ns.name, "getent", "ahostsv6" if v6 else "ahostsv4", name], capture_output=True, text=True)
    return {x.split()[0] for x in r.stdout.splitlines()}


def everyone(web):
    return next(g for g in web("GET", "/groups") if g["name"] == "All")["id"]


@mesh
def console_dns(say, lab, net, m):
    """控制台里设的域名解析：设备域名、自定义解析、按域名分流；全局出口时其余的都交给出口。"""
    c = m.control(net.site("ctl").hosts[0])
    near, far = Names(net.site("near").hosts[0], "192.0.2.1"), Names(net.site("far").hosts[0], "192.0.2.2")
    office = net.site("office", nat=3, hosts=2, lan="10.77.0.0/24")
    corp = Names(office.hosts[1], "10.77.0.9")
    a, b, x = m.member(net.site("a", nat=3).hosts[0], "a"), m.member(office.hosts[0], "b"), m.member(net.site("x", nat=3).hosts[0], "x")
    for n in (a, b, x):
        n.resolv.write_text(f"nameserver {(far if n is x else near).at}\noptions timeout:1\n")
        n.wwg("join", c.code("--auto"), "--name", n.name)
    a.reach(b)
    web = c.console()
    group = everyone(web)
    until("系统改用本程序解析", lambda: servers(a)[0] not in (near.at, far.at), 10)
    at = servers(a)[0]
    domain = web("GET", "/accounts")[0]["settings"]["dns_domain"]
    eq(getent(a, f"b.{domain}"), {b.addr()}, "设备域名")
    eq(getent(a, "b"), {b.addr()}, "只写设备名")
    if V6:
        eq(getent(a, f"b.{domain}", v6=True), {b.addr(True)}, "设备域名的 IPv6 地址")
    check(f"b.{domain}" in a.ns.run("getent", "hosts", b.addr()), "由地址查设备域名")
    eq(getent(a, f"nobody.{domain}"), set(), "没有的设备")
    eq((getent(a, "www.example.com"), corp.seen), ({"192.0.2.1"}, []), "其余的问原来的服务器")
    eq(lookup(a.ns, at, "big.example.com", tcp=True), ({"192.0.2.1"}, False), "用 TCP 查询")
    # 自定义解析，别名可以指到外面
    zone = web("POST", "/dns/zones", {"name": "z", "domain": "svc.example", "enabled": True, "enable_search_domain": True, "distribution_groups": [group]})["id"]
    for name, kind, to in (("web.svc.example", "A", "10.1.1.1"), ("nas.svc.example", "CNAME", f"b.{domain}"), ("out.svc.example", "CNAME", "www.example.com")):
        web("POST", f"/dns/zones/{zone}/records", {"name": name, "type": kind, "content": to, "ttl": 60})
    until("自定义解析", lambda: getent(a, "web") == {"10.1.1.1"}, 5)
    eq((getent(a, "nas.svc.example"), getent(a, "out.svc.example")), ({b.addr()}, {"192.0.2.1"}), "别名")
    # 公司的域名问内网里的服务器，要经 b 过去
    lan = web("POST", "/networks", {"name": "office"})["id"]
    web("POST", f"/networks/{lan}/resources", {"name": "lan", "address": "10.77.0.0/24", "enabled": True, "groups": [group]})
    web("POST", f"/networks/{lan}/routers", {"peer": web.peer("b")["id"], "metric": 10, "enabled": True, "masquerade": True})
    ns = {"name": "corp", "nameservers": [{"ip": corp.at, "ns_type": "udp", "port": 53}], "enabled": True, "groups": [group], "primary": False, "domains": ["corp.example"], "search_domains_enabled": False}
    web("POST", "/dns/nameservers", ns)
    until("公司的域名", lambda: getent(a, "git.corp.example") == {"10.77.0.9"}, 10)
    eq(getent(a, "www.example.com"), {"192.0.2.1"}, "别的域名不受影响")
    # 全局出口：其余的都由出口解析，设备域名和公司的域名照旧
    e = web("POST", "/exit-nodes", {"name": "东京", "description": "", "enabled": True, "auto_apply": False, "peers": [{"peer_id": web.peer("x")["id"], "metric": 100, "enabled": True}]})["id"]
    rule = {"name": "r", "enabled": True, "action": "accept", "bidirectional": False, "protocol": "all", "sources": [group], "destinationResource": {"id": e, "type": "exit_node"}}
    web("POST", "/policies", {"name": "用出口", "enabled": True, "rules": [rule]})
    until("看到出口", lambda: "东京" in a.wwg("exit"))
    a.wwg("exit", "use", "东京")
    until("由出口解析", lambda: getent(a, "www.example.com") == {"192.0.2.2"})
    near.seen.clear()
    eq((getent(a, "b"), getent(a, "git.corp.example"), getent(a, "other.example.com"), near.seen), ({b.addr()}, {"10.77.0.9"}, {"192.0.2.2"}, []), "用出口时")
    check("由 x 解析" in a.wwg("exit"), a.wwg("exit"))
    a.wwg("exit", "off")
    until("不用出口后恢复", lambda: getent(a, "www.example.com") == {"192.0.2.1"})
    a.wwg("set", "dns=false")
    until("可以不让它管", lambda: servers(a) == [near.at])
    a.wwg("set", "dns=true")
    until("再让它管", lambda: servers(a)[0] == at)
    a.stop()
    eq(servers(a), [near.at], "停下之后还原")
    # 二层模式下，那个虚拟的服务器也有自己的 MAC
    a.start()
    a.wwg("set", "tap=true")
    a.stop()
    a.start()
    until("二层模式", lambda: getent(a, "b") == {b.addr()})
    eq((getent(a, "git.corp.example"), getent(a, "www.example.com")), ({"10.77.0.9"}, {"192.0.2.1"}), "二层模式下")
    eq(lookup(a.ns, at, "big.example.com", tcp=True), ({"192.0.2.1"}, False), "二层模式下用 TCP 查询")
    say(f"设备域名、反向、别名、公司的域名、出口、二层模式都正常；系统看到的服务器是 {at}")


@mesh
def app(say, lab, net, m):
    """节点在手机应用里运行：网卡由应用建立，承载绕开隧道，域名经原来的网络解析，在同一个进程里反复开关。"""
    site = net.site("ctl").hosts[0]
    c = m.control(site, "--host", "ctl.example")
    near, far = Names(net.site("near").hosts[0], "192.0.2.1"), Names(net.site("far").hosts[0], "192.0.2.2")
    web, sx, sp = Echo(net.site("web").hosts[0]), net.site("x", nat=3), net.site("p", nat=3)
    x = m.join(sx.hosts[0], "x")
    x.resolv.write_text(f"nameserver {far.at}\n")
    p = m.phone(sp.hosts[0], "pixel-8-pro", PHONE_DNS=near.at, PHONE_HOSTS=f"ctl.example={site.ip4[0]}")
    p.wwg("join", c.code("--auto"))
    p.reach(x)
    check(x.peer("pixel-8-pro"), "应当用应用给出的设备名")
    check("应用解析 ctl.example" in p.log.read_text(), "控制器的域名应当由应用解析")
    check(p.status()["tun"].startswith("phone"), "网卡应当是应用建立的")
    until("直连", lambda: not p.path(x)["relay"])
    # 全局出口：承载自己不能进隧道
    x.wwg("offer", "--exit4")
    until("宣告出口", lambda: "x" in c.wwg("pending"))
    c.wwg("exit", "approve", "x")
    until("看到出口", lambda: "仅 IPv4" in p.wwg("exit"))
    p.wwg("exit", "use", "x")
    until("走出口", lambda: ask(p.ns, web.at, 1) == sx.public4)
    near.seen.clear()
    eq((lookup(p.ns, servers(p)[0]), near.seen), (({"192.0.2.2"}, False), []), "用出口时的解析")
    eq(p.ping(x, 10, 0.1)[0], 10, "用出口时到成员的连接")
    p.wwg("exit", "off")
    until("不走出口", lambda: ask(p.ns, web.at, 1) == sp.public4)
    # 启用控制台后由本程序解析，隧道以外的域名问原来的网络。系统的 DNS 已经指向本程序，不能再去读它。
    ui = c.console()
    everyone(ui)
    until("由本程序解析", lambda: servers(p) and servers(p)[0] not in (near.at, far.at), 10)
    at, domain = servers(p)[0], ui("GET", "/accounts")[0]["settings"]["dns_domain"]
    eq(lookup(p.ns, at, f"x.{domain}"), ({x.addr()}, False), "设备域名")
    eq((lookup(p.ns, at), lookup(p.ns, at, "big.example.com", tcp=True)), (({"192.0.2.1"}, False),) * 2, "其余的域名")
    eq(ui.peer("pixel-8-pro")["os"], "Android 15", "控制台里的系统版本")
    # 应用里的开关
    for i in range(3):
        p.wwg("stop")
        until("停下", lambda: p.log.read_text().count("停下之后的线程：phone、monitor\n") == i + 1, 12)
        until("重新开始", lambda: p.wwg("status", ok=False).returncode == 0)
        again = p.reach(x, 10)
    made = p.log.read_text().count("应用建立了")
    check(p.wwg("set", "tap=true", ok=False).returncode, "手机上不能用二层模式")
    say(f"建网卡 {made} 次；关掉再打开后 {again:.1f} s 连通，没有残留的线程；出口、DNS、设备名都正常")


@mesh
def console_paths(say, lab, net, m):
    """控制台里设的内网和出口：几台设备都能转发时用优先的，断了换下一台，回来再换回去；路由表各走各的。"""
    c = m.control(net.site("ctl").hosts[0])
    office = net.site("office", nat=3, hosts=3, lan="10.77.0.0/24")
    printer, hits = office.hosts[2], [Echo(net.site(f"web{i}").hosts[0]) for i in range(2)]
    shop = Echo(printer, 80)
    sa, sx, sy = net.site("a", nat=3), net.site("x", nat=3), net.site("y", nat=3)
    a, g1, g2 = m.join(sa.hosts[0], "a"), m.join(office.hosts[0], "g1"), m.join(office.hosts[1], "g2")
    x, y = m.join(sx.hosts[0], "x"), m.join(sy.hosts[0], "y")
    web = c.console()
    group = everyone(web)
    until("都出现在控制台里", lambda: all(web.peer(n) for n in ("a", "g1", "g2", "x", "y")))
    of = {n: web.peer(n)["id"] for n in ("a", "g1", "g2", "x", "y")}
    lan = web("POST", "/networks", {"name": "office"})["id"]
    web("POST", f"/networks/{lan}/resources", {"name": "打印机", "address": "10.77.0.0/24", "enabled": True, "groups": [group]})
    for n, metric in (("g1", 10), ("g2", 20)):
        web("POST", f"/networks/{lan}/routers", {"peer": of[n], "metric": metric, "enabled": True, "masquerade": True})
    at = (printer.ip4[0], 80)
    who = {office.hosts[0].ip4[0]: "g1", office.hosts[1].ip4[0]: "g2"}
    via = lambda: who.get(ask(a.ns, at, 0.5))  # noqa: E731
    until("经优先的一台", lambda: via() == "g1")
    g1.stop(9)
    t = time.monotonic()
    until("换到另一台", lambda: via() == "g2")
    moved = time.monotonic() - t
    g1.start()
    t = time.monotonic()
    until("回来之后换回去", lambda: via() == "g1", 50)
    back = time.monotonic() - t
    a.wwg("lan", "drop", "打印机")
    until("自己不要", lambda: not via())
    a.wwg("lan", "use", "打印机")
    until("又要了", lambda: via() == "g1")
    g1.wwg("set", "serve=false")
    until("设备自己不肯转发", lambda: not via())
    g1.wwg("set", "serve=true")
    until("又肯了", lambda: via() == "g1")
    # 出口：x 自动用作全局出口，路由表里另有一段走 y
    exits = {}
    for name, n, auto in (("东京", "x", True), ("大阪", "y", False)):
        exits[name] = web("POST", "/exit-nodes", {"name": name, "description": "", "enabled": True, "auto_apply": auto, "peers": [{"peer_id": of[n], "metric": 100, "enabled": True}]})["id"]
    rule = {"name": "r", "enabled": True, "action": "accept", "bidirectional": False, "protocol": "all", "sources": [group]}
    seen = lambda: [ask(a.ns, h.at, 1) for h in hits]  # noqa: E731
    eq(seen(), [sa.public4] * 2, "没有设出口时")
    for name, e in exits.items():
        web("POST", "/policies", {"name": f"用{name}", "enabled": True, "rules": [{**rule, "destinationResource": {"id": e, "type": "exit_node"}}]})
    web("POST", "/wwg/exit-routes", {"name": "t", "enabled": True, "networks": [f"{hits[1].at[0]}/32"], "via": exits["大阪"], "groups": [group]})
    until("自动用出口，路由表各走各的", lambda: seen() == [sx.public4, sy.public4])
    check(ask(x.ns, hits[0].at, 1) == sx.public4, "出口自己上不了网")
    a.wwg("exit", "off")
    until("自己关掉全局出口，路由表照旧", lambda: seen() == [sa.public4, sy.public4])
    a.wwg("exit", "use", "大阪")
    until("自己选一个", lambda: seen() == [sy.public4] * 2)
    check(ask(y.ns, hits[0].at, 1) == sx.public4, "大阪自己也用东京，替别人转发的却应当从自己的网络出去")
    a.wwg("exit", "default")
    until("照网络的安排", lambda: seen() == [sx.public4, sy.public4])
    say(f"优先的一台断电后 {moved:.1f} s 换到另一台，回来 {back:.1f} s 后换回去；自动出口和路由表各走各的")


@mesh
def console_live(say, lab, net, m):
    """即时指标只在有人看时上报；测速由设备执行，过程和结果传回控制台。"""
    c = m.control(net.site("ctl").hosts[0])
    line = {"rate": 200, "delay": 10, "loss": 1}
    a, b = (m.join(net.site(n, nat=3, link=line).hosts[0], n) for n in "ab")
    web = c.console()
    until("都出现在控制台里", lambda: web.peer("a") and web.peer("b"))
    ia, ib = web.peer("a")["id"], web.peer("b")["id"]
    a.reach(b)
    ask_for = {"from": ia, "to": ib, "direction": "both", "seconds": 3}
    t = web("POST", "/wwg/speedtests", ask_for)
    check(t["status"] == "running", f"没有开始：{t}")
    code, v = web("POST", "/wwg/speedtests", ask_for, ok=False)
    check(code == 409, f"同时测两次：{code} {v}")
    *points, (name, end) = web.events(f"/wwg/speedtests/{t['id']}/live", 40)
    check(name == "end" and end["status"] == "done", f"没有做完：{name} {end}")
    for way in ("up", "down"):
        r, some = end[way], [p for n, p in points if n == "sample" and p["phase"] == way]
        # 两端各丢 1%，共 2%；测速会把 200 Mbps 填满，再加上排队溢出的
        check(r["rate"] > 60 and 0.3 < r["loss"] < 5 and r["residual"] < 0.3 and r["delay"]["min"] > 38, f"{way} 的结果不对：{end}")
        check(8 <= len(some) <= 13 and max(p["mbps"] for p in some) > 60 and any(p["rtt_ms"] for p in some), f"{way} 的过程不对：{some}")
        check(all(p < q for p, q in itertools.pairwise(p["t"] for p in some)), f"时刻不对：{some}")
    check(end["idle"]["min"] > 38 and any(p["phase"] == "idle" for _, p in points) and end["kind"] == "udp" and not end["relayed"], f"结果不对：{end}")

    # 中途停下，双方都不再发
    t = web("POST", "/wwg/speedtests", {**ask_for, "direction": "down", "seconds": 20})
    until("开始收", lambda: any(p["mbps"] for p in web("GET", f"/wwg/speedtests/{t['id']}")["samples"]))
    check(web("POST", f"/wwg/speedtests/{t['id']}/cancel")["status"] == "canceled", "没有停下")
    time.sleep(1)
    sent = lambda: b.peer(a)["link"]["wire_tx"]  # noqa: E731
    old = sent()
    time.sleep(1)
    check(sent() - old < 100_000, "停下之后对方还在发")
    # 按大约 40 Mbps 一直发
    sink = b.ns.socket(socket.AF_INET, socket.SOCK_DGRAM)
    at = (b.addr(), 9000)
    sink.bind(at)
    out, stop = a.ns.socket(socket.AF_INET, socket.SOCK_DGRAM), threading.Event()

    def flood():
        while not stop.wait(0.002):
            for _ in range(8):
                out.sendto(bytes(1250), at)

    sender = threading.Thread(target=flood)
    sender.start()
    ticks = []
    try:
        for _, v in web.events(f"/wwg/live/peers/{ia}?detail={ib}"):
            ticks.append(next((x for x in v["links"] or [] if x["peer"] == ib), None))
            if len(ticks) == 10:
                break
        whole = [v for _, v in zip(range(5), (v for _, v in web.events("/wwg/live?peers=1")))][-1]
    finally:
        stop.set()
        sender.join()
    first = next((i for i, x in enumerate(ticks) if x and x["up"] and x["tx_bps"]), None)
    check(first is not None and first <= 4, f"迟迟没有指标：{ticks}")
    v = ticks[-1]
    check(15e6 < v["tx_bps"] < 45e6 and v["wire_bps"] > v["tx_bps"] and v["rx_bps"] < 1e6, f"速率不对：{v}")
    check(v["kind"] == "udp" and not v["relayed"] and 38 < v["min_rtt_ms"] < 60 and v["mtu"] > 1000 and v["cipher"], f"线路不对：{v}")
    check(v["paths"] and v["paths"][0]["active"], f"没有承载的明细：{v}")
    loss = [x["tx_loss"] for x in ticks[first + 3 :] if x["tx_loss"] is not None]
    check(loss and 0.2 < sum(loss) / len(loss) < 4 and v["tx_residual"] < 0.5, f"丢包不对：{ticks}")
    check(whole["links_up"] == 1 and whole["links_relayed"] == 0 and whole["bps"] > 15e6 and whole["busiest"][0]["from"] == ia, f"总览不对：{whole}")
    check(whole["peers"][ia][0] > 15e6 and whole["peers"][ib][1] > 15e6, f"各设备的速率不对：{whole}")
    # 没有人看了就不再报：与控制器之间没有流量
    wire = lambda: a.status()["control"]["link"]["wire_tx"]  # noqa: E731
    time.sleep(12)
    old = wire()
    time.sleep(5)
    quiet = wire() - old
    check(quiet < 2000, f"没有人看了，5 秒里还发了 {quiet} 字节")

    b.wwg("set", "remote_test=false")

    def refused():
        t = web("POST", "/wwg/speedtests", ask_for)
        if t["status"] == "running":  # 设置还没有传到控制台
            web("POST", f"/wwg/speedtests/{t['id']}/cancel")
        return "不允许" in (t["error"] or "")

    until("不许测了", refused)
    say(f"发送 {ticks[-1]['tx_bps'] / 1e6:.0f} Mbps，丢包 {sum(loss) / len(loss):.1f}%；没有人看时 5 秒发 {quiet} 字节；测速 {end['up']['rate']:.0f}/{end['down']['rate']:.0f} Mbps，丢包 {end['up']['loss']:.1f}/{end['down']['loss']:.1f}%")


@mesh
def console_names(say, lab, net, m):
    """按域名走指定设备：由它解析，解析出来的地址经它去；别的域名、别的地址都不行。"""
    c = m.control(net.site("ctl").hosts[0])
    near = Names(net.site("near").hosts[0], "192.0.2.1")
    office = net.site("office", nat=3, hosts=3, lan="10.77.0.0/24")
    inner, other = office.hosts[1], office.hosts[2]
    corp = Names(other, inner.ip4[0], inner.ip6[0] if V6 else None)
    shop = Echo(inner, 80)
    Echo(inner, 81)
    Echo(other, 80)
    if V6:
        kept = [Echo(inner, port, v6=True) for port in (80, 81)] + [Echo(other, 80, v6=True)]
        check(len(kept) == 3, "服务")
    a, b = m.member(net.site("a", nat=3).hosts[0], "a"), m.member(office.hosts[0], "b")
    b.resolv.write_text(f"nameserver {corp.at}\n")
    b.wwg("join", c.code("--auto"), "--name", "b")
    a.resolv.write_text(f"nameserver {near.at}\noptions timeout:1\n")
    a.wwg("join", c.code("--auto"), "--name", "a")
    web = c.console()
    users, sites = (web("POST", "/groups", {"name": n, "peers": p})["id"] for n, p in (("users", [until("出现", lambda: web.peer("a"))["id"]]), ("sites", [])))
    lan = web("POST", "/networks", {"name": "office"})["id"]
    web("POST", f"/networks/{lan}/resources", {"name": "公司网站", "address": "*.corp.example", "enabled": True, "groups": [sites]})
    web("POST", f"/networks/{lan}/routers", {"peer": web.peer("b")["id"], "metric": 10, "enabled": True, "masquerade": True})
    first = web("GET", "/policies")[0]["id"]
    rule = {"name": "r", "enabled": True, "action": "accept", "bidirectional": False, "protocol": "tcp", "ports": ["80"], "sources": [users], "destinations": [sites]}
    web("PUT", f"/policies/{first}", {"name": "p", "enabled": True, "rules": [rule]})
    until("看到这一项", lambda: "公司网站" in a.wwg("lan"))
    at = inner.ip4[0]
    until("系统改用本程序解析", lambda: servers(a)[0] != near.at)
    eq(ask(a.ns, (at, 80), 1), None, "解析之前就能连")
    eq(getent(a, "www.example.com"), {"192.0.2.1"}, "别的域名")
    t = time.monotonic()
    eq(getent(a, "git.corp.example"), {at}, "由 b 解析")
    eq(ask(a.ns, (at, 80), 1), office.hosts[0].ip4[0], "解析之后立即连接")
    took = time.monotonic() - t
    check(near.seen and not any("corp" in str(x) for x in near.seen), "问错了服务器")
    eq((ask(a.ns, (at, 81), 1), ask(a.ns, (other.ip4[0], 80), 1), a.ping(b, count=1, wait=1)[0]), (None, None, 0), "没有放行的端口和地址")
    if V6:
        six = inner.ip6[0]
        eq(getent(a, "git.corp.example", v6=True), {six}, "由 b 解析 IPv6 地址")
        eq((ask(a.ns, (six, 80), 1), ask(a.ns, (six, 81), 1)), (office.hosts[0].ip6[0], None), "IPv6 经 b 去，只通放行的端口")
    got = lookup(a.ns, b.addr(), "www.example.com", timeout=2)
    eq((got, corp.seen.count("x")), ((set(), False), 0), "直接请 b 解析别的域名，应当拒绝")
    eq(lookup(a.ns, servers(a)[0], "shop.corp.example", tcp=True), ({at}, False), "用 TCP 查询")
    # 转发的设备重启之后不记得解析过什么，本机会再问一遍
    b.stop()
    b.start()
    t = time.monotonic()
    until("重启之后又能连", lambda: ask(a.ns, (at, 80), 0.5))
    again = time.monotonic() - t
    rule["enabled"] = False
    web("PUT", f"/policies/{first}", {"name": "p", "enabled": False, "rules": [rule]})
    until("收回之后不能再连", lambda: not ask(a.ns, (at, 80), 0.5), 5)
    eq(getent(a, "git.corp.example"), {"192.0.2.1"}, "收回之后由原来的服务器解析")
    say(f"解析加连接 {took * 1e3:.0f} ms，第一个连接就走对；b 重启后 {again:.1f} s 恢复")


def main():
    args, jobs = sys.argv[1:], 3
    if "-j" in args:
        i = args.index("-j")
        jobs = int(args[i + 1])
        del args[i:i + 2]
    if args[:1] == ["--one"]:
        t = time.monotonic()
        lines = []
        try:
            TESTS[args[1]](lambda *a: lines.append(" ".join(map(str, a))))
        except BaseException:
            print("；".join(lines))
            traceback.print_exc()
            sys.exit(1)
        print(f"{time.monotonic() - t:.0f} s  " + "；".join(lines))
        return
    names = args or list(TESTS)
    if bad := [n for n in names if n not in TESTS]:
        raise SystemExit(f"没有这一项：{bad}；可选：{' '.join(TESTS)}")
    # 每项一个进程：拓扑的名字按进程号区分，而且一项出错不影响其他。
    queue, failed, lock = list(names), [], threading.Lock()

    def work():
        while True:
            with lock:
                if not queue:
                    return
                n = queue.pop(0)
            r = subprocess.run([sys.executable, __file__, "--one", n], capture_output=True, text=True)
            with lock:
                print(f"{'通过' if r.returncode == 0 else '失败'}  {n:<9}{r.stdout.strip()}", flush=True)
                if r.returncode:
                    failed.append(n)
                    print("    " + r.stderr.strip()[-9000:].replace("\n", "\n    "), flush=True)

    ts = [threading.Thread(target=work) for _ in range(jobs)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    print(f"{len(names) - len(failed)}/{len(names)} 通过")
    sys.exit(bool(failed))


if __name__ == "__main__":
    main()
