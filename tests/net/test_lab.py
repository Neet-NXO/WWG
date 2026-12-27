#!/usr/bin/env python3
"""检查测试拓扑本身：链路参数、地址转换、封锁、MTU 和清理。运行：python3 tests/net/test_lab.py [-v] [-k 名称]"""
import contextlib
import errno
import os
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lab
from lab import Lab, LabError

UDP = (socket.AF_INET, socket.SOCK_DGRAM)
IP_MTU_DISCOVER, IP_PMTUDISC_DO, IP_MTU = 10, 2, 14


def udp(ns, port=0, timeout=0.3):
    s = ns.socket(*UDP)
    s.bind(("0.0.0.0", port))
    s.settimeout(timeout)
    return s


def drain(s):
    """收到没有新的为止，返回各包的（到达时刻，内容，来源）。"""
    out = []
    while True:
        try:
            d, who = s.recvfrom(4096)
        except TimeoutError:
            return out
        out.append((time.monotonic(), d, who))


def arrivals(s):
    """收到没有新的为止，返回各包的（内核记下的到达时刻，内容）。不受本程序何时被调度影响。"""
    out = []
    while True:
        try:
            d, extra, *_ = s.recvmsg(4096, 64)
        except TimeoutError:
            return out
        out.append((int.from_bytes(extra[0][2][:8], sys.byteorder) + int.from_bytes(extra[0][2][8:16], sys.byteorder) / 1e9, d))


def priority(n):
    """连同之后启动的程序一起改变优先级；内核按会话分组调度时，要改的是整组的。"""
    os.setpriority(os.PRIO_PROCESS, 0, n)
    if os.path.exists("/proc/self/autogroup"):
        Path("/proc/self/autogroup").write_text(str(n))


def got(s, data):
    return any(d == data for _, d, _ in drain(s))


class Pair(unittest.TestCase):
    """两个节点之间的模拟链路。"""

    def test_delay_rate_queue(self):
        with Lab() as l:
            a, b, (link,) = l.pair(dict(rate=(20, 50), delay=(30, 10), buf=1))
            x, y = udp(a), udp(b, 7000)
            rtt = []
            for _ in range(10):
                t = time.monotonic()
                x.sendto(b"ping", (b.ip4[0], 7000))
                y.sendto(b"pong", y.recvfrom(99)[1])
                x.recvfrom(99)
                rtt.append(time.monotonic() - t)
            self.assertGreaterEqual(min(rtt), 0.040)
            self.assertLess(min(rtt), 0.043)
            link.stats()
            # 队列为 20 Mbps × 40 ms = 100 KB；一次发 300 KB，约三分之二被丢弃，其余按 20 Mbps 送出。
            for i in range(200):
                x.sendto(i.to_bytes(2) + bytes(1470), (b.ip4[0], 7000))
            r = drain(y)
            self.assertEqual([d[:2] for _, d, _ in r], sorted(d[:2] for _, d, _ in r))
            self.assertIn(len(r), range(64, 80))
            rate = (len(r) - 1) * 1500 * 8 / (r[-1][0] - r[0][0]) / 1e6
            self.assertAlmostEqual(rate, 20, delta=4)
            s = link.stats()["ab"]
            self.assertEqual((s["received"], s["overflow"], s["cut"]), (210, 200 - len(r), 0))
            self.assertAlmostEqual(s["queue_ms"]["max"], 40, delta=2)
            self.assertLess(s["late_ms"]["p50"], 10)

    def test_measured(self):
        """100 Mbps、单向 25 ms、平均连丢 5 包共 5%：先用 50 Mbps 发，再用 500 Mbps 发，实测都要对得上。"""
        self.addCleanup(priority, 0)
        priority(-15)  # 与 bench.py 相同，否则同时在测速时，这里连 100 Mbps 都发不出来
        with Lab() as l:
            a, b, (link,) = l.pair(dict(rate=100, delay=25, loss=5, burst=5))
            x, y = udp(a), udp(b, 7000, 1)
            y.setsockopt(socket.SOL_SOCKET, 33, 64 << 20)  # SO_RCVBUFFORCE
            y.setsockopt(socket.SOL_SOCKET, 35, 1)  # SO_TIMESTAMPNS
            x.connect((b.ip4[0], 7000))
            slow, total, due = 8_000, 33_000, time.monotonic()
            for i in range(total):
                x.send(i.to_bytes(4) + time.time_ns().to_bytes(8) + bytes(1460))
                due += 0.012 / (50 if i < slow else 500)
                time.sleep(max(0, due - time.monotonic()) // 0.001 * 0.001)
            r = [(int.from_bytes(d[:4]), t, (t - int.from_bytes(d[4:12]) / 1e9) * 1e3) for t, d in arrivals(y)]
            s = link.stats()["ab"]
            self.assertEqual((s["received"], s["forwarded"], s["missed"]), (total, len(r), 0))
            # 时延：传播 25 ms，自己发完要 0.12 ms；队列满时另加 50 ms。机器忙时收发都会断断续续，因此看中位数和最大值。
            first, last = [x for x in r if x[0] < slow], [x for x in r if x[0] >= slow + 3000]
            self.assertGreaterEqual(min(x[2] for x in r), 25.12)
            self.assertAlmostEqual(statistics.median(x[2] for x in first), 25.5, delta=1)
            self.assertGreater(s["overflow"], 0)
            self.assertAlmostEqual(s["queue_ms"]["max"], 50, delta=2)
            self.assertGreater(max(x[2] for x in last), 74.5)
            # 速率：丢掉的包也占用了带宽，因此收到的约为 95 Mbps。
            lost = 1 - len(first) / slow
            rates = [500 * 0.012 / (q[1] - p[1]) for p, q in zip(last, last[500:])]
            self.assertAlmostEqual(statistics.median(rates), 95, delta=3)
            # 丢包：没有溢出时，缺的都是模拟器按要求丢的。
            gaps = [q[0] - p[0] - 1 for p, q in zip(first, first[1:]) if q[0] > p[0] + 1]
            self.assertAlmostEqual(lost, 0.05, delta=0.012)
            self.assertAlmostEqual(statistics.fmean(gaps), 5, delta=1)
            self.assertEqual(s["forwarded"] + s["lost"] + s["overflow"], total)

    def test_every_packet_is_counted(self):
        """模拟器没有及时取走、被网卡丢掉的包也要报告。"""
        with Lab() as l:
            a, b, (link,) = l.pair(dict(delay=1))
            a.ip(f"link set {link.dev} txqueuelen 10")
            x, y = udp(a), udp(b, 7000)
            link.proc.send_signal(signal.SIGSTOP)
            os.waitpid(link.proc.pid, os.WUNTRACED)  # 等到真的停下
            for _ in range(50):
                x.sendto(b"x", (b.ip4[0], 7000))
            link.proc.send_signal(signal.SIGCONT)
            r, s = drain(y), link.stats()
            self.assertGreater(s["ab"]["missed"], 30)
            self.assertEqual(s["ab"]["missed"] + len(r), 50)
            self.assertEqual(s["ba"]["missed"], 0)

    def test_many_commands_at_once(self):
        with Lab() as l:
            _, _, (link,) = l.pair({})
            link.proc.stdin.write("rate 5\n" * 1000 + "loss 200\n")
            link.proc.stdin.flush()
            out, end = b"", time.monotonic() + 5
            os.set_blocking(link.proc.stdout.fileno(), False)
            while out.count(b"\n") < 1001 and time.monotonic() < end:
                time.sleep(0.01)
                with contextlib.suppress(BlockingIOError):
                    out += os.read(link.proc.stdout.fileno(), 1 << 16)
            self.assertEqual((out.count(b'{"ok":true}\n'), out.count(b"error")), (1000, 1))

    def test_loss_and_changes(self):
        with Lab() as l:
            a, b, (link,) = l.pair(dict(delay=1, loss=(20, 0), burst=4))
            x, y = udp(a, 7000), udp(b, 7000)
            y.setsockopt(socket.SOL_SOCKET, 33, 8 << 20)  # SO_RCVBUFFORCE

            def burst(s, to, n=4000):
                for i in range(n):
                    s.sendto(i.to_bytes(2), (to, 7000))
                    if i % 100 == 0:
                        time.sleep(0.002)

            burst(x, b.ip4[0])
            n = [int.from_bytes(d) for _, d, _ in drain(y)]
            gaps = [q - p - 1 for p, q in zip([-1] + n, n + [4000]) if q > p + 1]
            self.assertAlmostEqual(1 - len(n) / 4000, 0.2, delta=0.05)
            self.assertAlmostEqual(sum(gaps) / len(gaps), 4, delta=1)
            self.assertEqual(link.stats()["ab"]["lost"], 4000 - len(n))
            burst(y, a.ip4[0], 100)
            self.assertEqual(len(drain(x)), 100)
            # 断开、恢复、改参数
            link.set(loss=0)
            link.down()
            x.sendto(b"x", (b.ip4[0], 7000))
            self.assertFalse(drain(y))
            link.up()
            x.sendto(b"x", (b.ip4[0], 7000))
            self.assertTrue(got(y, b"x"))
            with self.assertRaises(LabError):
                link.set(loss=200)
            self.assertEqual(link.stats()["ab"]["cut"], 1)

    def test_several_links(self):
        with Lab() as l:
            a, b, links = l.pair({}, dict(delay=20))
            y = udp(b, 7000)
            for k in (0, 1):
                x = a.socket(*UDP)
                x.bind((a.ip4[k], 0))
                x.sendto(b"%d" % k, (b.ip4[k], 7000))
            self.assertEqual({(d, w[0]) for _, d, w in drain(y)}, {(b"0", "10.9.0.1"), (b"1", "10.9.1.1")})
            links[0].down()
            x.sendto(b"still", (b.ip4[1], 7000))
            self.assertTrue(got(y, b"still"))

    def test_per_flow_limit(self):
        with Lab() as l:
            a, b, (link,) = l.pair(dict(flow=8, delay=5))
            y = udp(b, 7000)
            y.setsockopt(socket.SOL_SOCKET, 33, 8 << 20)
            xs = [udp(a) for _ in range(3)]
            t = time.monotonic()
            for i in range(40):
                for x in xs:
                    x.sendto(bytes(1472), (b.ip4[0], 7000))
            t = time.monotonic() - t
            r = drain(y)
            # 每条流的队列能放 16 个包，每 1.5 ms 送走一个；三条流互不影响。机器忙时包会晚到，多留 7 个的余地。
            for x in xs:
                n = sum(w[1] == x.getsockname()[1] for *_, w in r)
                self.assertIn(n, range(16, 24 + int(t / 0.0015)))
            self.assertEqual(link.stats()["ab"]["flows"], 3)

    def test_ipv6_packets(self):
        """不需要内核支持 IPv6：直接从链路层收发。"""
        with Lab() as l:
            a, b, (link,) = l.pair(dict(delay=1, flow=1))
            kind = (socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x86DD))
            x, y = a.socket(*kind), b.socket(*kind)
            for s in (x, y):
                s.bind((link.dev, 0x86DD))
                s.settimeout(0.3)
            head = bytes.fromhex("60000000000c1140") + bytes(15) + b"\1" + bytes(15) + b"\2"
            pkts = [head + p.to_bytes(2) + bytes(10) for p in (1, 1, 2)]
            for p in pkts:
                x.sendto(p, (link.dev, 0x86DD))
            self.assertCountEqual([d for _, d, _ in drain(y)], pkts)
            s = link.stats()["ab"]
            self.assertEqual((s["forwarded"], s["flows"]), (3, 2))

    def test_block_udp(self):
        with Lab() as l:
            a, b, _ = l.pair({})
            x, y = udp(a, 7000), udp(b, 7000)
            t = b.socket()
            t.bind(("0.0.0.0", 80))
            t.listen()
            b.block_udp()
            x.sendto(b"x", (b.ip4[0], 7000))
            self.assertFalse(drain(y))
            c = a.socket()
            c.settimeout(2)
            c.connect((b.ip4[0], 80))
            b.block_udp(False)
            x.sendto(b"y", (b.ip4[0], 7000))
            self.assertTrue(got(y, b"y"))


class Internet(unittest.TestCase):
    """公网、地址转换和 MTU。"""

    def test_nat_behaviour(self):
        with Lab() as l:
            net = l.inet(v6=False)
            x, y = (net.site(n).hosts[0] for n in "xy")
            want = {
                None: ("none", "endpoint", "endpoint", True, True),
                1: ("NAT1", "endpoint", "endpoint", False, True),
                3: ("NAT3", "endpoint", "port", False, True),
                4: ("NAT4", "port", "port", False, False),
            }
            for nat, w in want.items():
                # 全锥形时，进站点的包丢掉一半，也不能认错。
                s = net.site(f"n{nat}", nat=nat, hosts=2, link={3: dict(delay=2), 1: dict(loss=(50, 0))}.get(nat))
                for h in s.hosts:
                    r = l.natcheck(h, x, y, wait=100)
                    self.assertEqual(tuple(r[k] for k in ("type", "mapping", "filtering", "early", "stable")), w, r)
                    outside = {m.rsplit(":", 1)[0] for m in r["mapped"]}
                    self.assertEqual(outside, {s.public4 if nat else h.ip4[0]})
                    if nat == 4:
                        ports = [int(m.rsplit(":", 1)[1]) for m in r["mapped"]]
                        self.assertEqual(len(set(ports)), 4)
                        self.assertGreater(max(ports) - min(ports), 100)

    def test_full_cone_survives_replies(self):
        """外面发起的连接，内网主机回答时不能把端口记到对方名下。"""
        with Lab() as l:
            net = l.inet(v6=False)
            x, y = (udp(net.site(n).hosts[0]) for n in "xy")
            s = net.site("home", nat=1)
            h = udp(s.hosts[0], 5000)
            h.sendto(b"out", (net.sites[0].public4, x.getsockname()[1]))
            self.assertEqual(x.recvfrom(9)[1], (s.public4, 5000))
            y.sendto(b"in", (s.public4, 5000))
            who = h.recvfrom(9)[1]
            # 相当于很久没有往外发，记录过期了，而连接还在。
            s.gw.run("nft", "delete", "element", "inet", l.id, "cone", "{ 5000 }")
            h.sendto(b"answer", who)
            self.assertTrue(got(y, b"answer"))
            udp(net.sites[0].hosts[0]).sendto(b"new", (s.public4, 5000))
            self.assertTrue(got(h, b"new"))

    def punch(self, a, b, server):
        """双方先问服务器自己的外部地址，再同时向对方发包，收到的一方照来源地址回复；返回是否通了。"""
        s, ends = udp(server, 0, 0.1), []
        for h in (a, b):
            x = udp(h, 0, 0.1)
            x.sendto(b"hi", (server.ip4[0], s.getsockname()[1]))
            ends.append((x, s.recvfrom(9)[1]))
        (x, xe), (y, ye) = ends
        for _ in range(3):
            x.sendto(b"try", ye)
            y.sendto(b"try", xe)
            time.sleep(0.01)
        seen = 0
        for e in (x, y, x, y):
            for _, d, who in drain(e):
                seen |= 1 << (e is y)
                if d == b"try":
                    e.sendto(b"ok", who)
        return seen == 3

    def test_hole_punching(self):
        with Lab() as l:
            net = l.inet(v6=False)
            server = net.site("s").hosts[0]
            h = {n: [net.site(f"n{n}{i}", nat=n, lan="192.168.1.0/24").hosts[0] for i in "ab"] for n in (1, 3, 4)}
            result = {(p, q): self.punch(h[p][0], h[q][1], server) for p in h for q in h if p <= q}
            self.assertEqual(result, {(1, 1): True, (1, 3): True, (1, 4): True, (3, 3): True, (3, 4): False, (4, 4): False})

    def test_same_lan_and_blocked_udp(self):
        with Lab() as l:
            net = l.inet(v6=False)
            far = net.site("far").hosts[0]
            s = net.site("home", nat=3, hosts=2)
            a, b = s.hosts
            x, y, z = udp(a), udp(b, 7000), udp(far, 7000)
            s.block_udp()
            x.sendto(b"lan", (b.ip4[0], 7000))
            self.assertTrue(got(y, b"lan"))
            x.sendto(b"wan", (far.ip4[0], 7000))
            self.assertFalse(drain(z))
            t = far.socket()
            t.bind(("0.0.0.0", 443))
            t.listen()
            c = a.socket()
            c.settimeout(2)
            c.connect((far.ip4[0], 443))
            self.assertEqual(t.accept()[1][0], s.public4)
            s.block_udp(False)
            x.sendto(b"wan", (far.ip4[0], 7000))
            self.assertTrue(got(z, b"wan"))

    def test_mtu(self):
        """两个方向上：过大的包都被丢弃；平时发送方得知上限，黑洞时一无所知。"""
        with Lab() as l:
            net = l.inet(v6=False)
            far, s = net.site("far").hosts[0], net.site("home", nat=3)
            for hole in (False, True):
                x, y = udp(s.hosts[0]), udp(far)
                s.mtu(1400, blackhole=hole)
                x.sendto(b"hi", (far.ip4[0], y.getsockname()[1]))
                there = y.recvfrom(9)[1]
                x.connect((far.ip4[0], y.getsockname()[1]))
                y.connect(there)
                for p, q in ((x, y), (y, x)):
                    p.setsockopt(socket.IPPROTO_IP, IP_MTU_DISCOVER, IP_PMTUDISC_DO)
                    q.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)  # 清除上一轮留下的错误
                    p.send(bytes(1372))
                    self.assertEqual(len(q.recv(2000)), 1372)
                    p.send(bytes(1373))
                    if hole:
                        self.assertFalse(drain(q))
                        self.assertEqual(p.getsockopt(socket.IPPROTO_IP, IP_MTU), 1500)
                    else:
                        time.sleep(0.05)
                        with self.assertRaises(OSError) as e:
                            p.send(bytes(1373))
                            p.send(bytes(1373))
                        self.assertEqual(e.exception.errno, errno.EMSGSIZE)
                        self.assertEqual(p.getsockopt(socket.IPPROTO_IP, IP_MTU), 1400)
                for h in (s.hosts[0], far):
                    h.ip("route flush cache")
            # 恢复之后大包又能通过
            s.mtu(1500)
            x, y = udp(s.hosts[0]), udp(far, 7000)
            x.setsockopt(socket.IPPROTO_IP, IP_MTU_DISCOVER, IP_PMTUDISC_DO)
            x.sendto(bytes(1472), (far.ip4[0], 7000))
            self.assertTrue(got(y, bytes(1472)))

    @unittest.skipUnless(lab.V6, "本机内核没有启用 IPv6")
    def test_ipv6(self):
        with Lab() as l:
            net = l.inet()
            x, y = (net.site(n).hosts[0] for n in "xy")
            r = l.natcheck(x, y, net.site("z").hosts[0], v6=True, wait=100)
            self.assertEqual((r["type"], r["filtering"]), ("none", "endpoint"))
            # 家用路由器后面：地址不变，但只放行联系过的
            r = l.natcheck(net.site("home", nat=3).hosts[0], x, y, v6=True, wait=100)
            self.assertEqual((r["type"], r["filtering"], r["early"], r["stable"]), ("none", "port", False, True))
            s = net.site("small")
            s.mtu(1400)
            p, q = s.hosts[0].socket(socket.AF_INET6, socket.SOCK_DGRAM), x.socket(socket.AF_INET6, socket.SOCK_DGRAM)
            q.bind(("::", 7000))
            q.settimeout(0.3)
            p.connect((x.ip6[0], 7000))
            p.setsockopt(socket.IPPROTO_IPV6, 23, 2)  # IPV6_MTU_DISCOVER, DO
            p.send(bytes(1400))
            self.assertFalse(drain(q))
            with self.assertRaises(OSError):
                p.send(bytes(1400))


class Cleanup(unittest.TestCase):
    """无论怎样结束，都不留下命名空间和程序，也不碰默认命名空间。"""

    SCRIPT = """
import sys, time, os
sys.path.insert(0, sys.argv[1])
from lab import Lab
with Lab() as l:
    a, b, _ = l.pair(dict(rate=10))
    l.inet(v6=False).site("s", nat=1)
    a.spawn("setsid", "sleep", "1000")
    os.makedirs(f"/etc/netns/{a.name}")
    print(l.id, flush=True)
    how = sys.argv[2]
    if how == "error": raise ValueError
    if how == "exit": sys.exit(3)
    if how != "normal": time.sleep(1000)
"""

    @staticmethod
    def outside():
        """默认命名空间的网络设置。"""
        cmds = ("ip rule", "nft list ruleset", "sysctl -a -r net.ipv4.(ip_forward|tcp_.*mem|tcp_no_metrics_save)", "ip -br addr", "ip route show table all")
        return {c: lab.run(*c.split()) for c in cmds}

    def test_every_way_to_end(self):
        before = self.outside()
        for how in ("normal", "exit", "error", signal.SIGINT, signal.SIGTERM, signal.SIGKILL):
            cmd = [sys.executable, "-c", self.SCRIPT, os.path.dirname(lab.__file__), str(how)]
            with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True) as p:
                name = p.stdout.readline().strip()
                self.assertEqual(name, f"wwg{p.pid}")
                if isinstance(how, signal.Signals):
                    self.assertTrue(any(n.startswith(name) for n in os.listdir(lab.NETNS)))
                    self.assertEqual(self.outside(), before, how)
                    p.send_signal(how)
                p.stdout.read()  # 所有程序都结束后才会读到末尾
            end = time.monotonic() + 5
            while time.monotonic() < end and subprocess.run(["pgrep", "-f", name], stdout=subprocess.DEVNULL).returncode == 0:
                time.sleep(0.02)
            self.assertFalse([n for d in (lab.NETNS, lab.ETC) for n in os.listdir(d) if n.startswith(name)], how)
            self.assertEqual(self.outside(), before, how)

    def test_killed_while_building(self):
        """脚本被强行结束时，它启动的 ip 可能还在建命名空间。这里让它慢 0.3 秒。"""
        with tempfile.TemporaryDirectory() as dir:
            slow = Path(dir) / "ip"
            slow.write_text(f'#!/bin/sh\n[ "$1 $2" = "netns add" ] && sleep 0.3\nexec {shutil.which("ip")} "$@"\n')
            slow.chmod(0o755)
            cmd = [sys.executable, "-c", self.SCRIPT, os.path.dirname(lab.__file__), "wait"]
            with subprocess.Popen(cmd, env={**os.environ, "PATH": f"{dir}:{os.environ['PATH']}"}, stdout=subprocess.PIPE) as p:
                time.sleep(0.5)  # 第一个已建好，第二个正在建
                p.kill()
                p.stdout.read()
            time.sleep(0.5)
            self.assertEqual(lab.spaces(f"wwg{p.pid}"), [])

    def test_failure_inside(self):
        with self.assertRaises(LabError), Lab() as l:
            l.pair(dict(rate="x"))
        with Lab() as l:
            with self.assertRaises(LabError):
                l.ns("a").run("false")


if __name__ == "__main__":
    unittest.main()
