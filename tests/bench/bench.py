#!/usr/bin/env python3
"""测速：在两个命名空间之间经模拟链路真实收发，内层是内核 TCP（iperf3）。需要 root、iperf3、4 个核心。

    cargo build --release -p wwg-sim                             # 链路模拟器；WWG_BIN 可指定程序目录
    tests/bench/bench.py tun --rtt 50 --loss 0,5,5b5             # 场景可以写几个，用逗号隔开；all 为全部
    tests/bench/bench.py tun -s "proto" -s "proto fec=0" -s wwg  # 轮流测几个对象
    tests/bench/bench.py table 结果.jsonl …                      # 重新打印表格

场景：
    tun     一条总带宽：往返时延 × 丢包 × 内层算法
    multi   每条流单独限速，隧道自动增加承载：每流上限 × 丢包 × 内层算法
    burst   几种突发丢包
    flap    切换：反复停用再启用一半承载；两条链路断开其中一条、两秒后恢复
    start   新连接起步，记录每 0.25 秒的速率
    share   所有承载共用一条总带宽，看条数能否减下来
    owd     往返 10 ms，看小包时延和隧道测到的最小往返；另有一项定时暂停接收端，模拟线程被打断
    mix     大流跑满时，同时测小包往返和 100 KB 新连接的用时

丢包写成“百分比”或“百分比b平均连丢个数”，如 5b5。对象写成“名称[@程序目录] [键=值 …]”，键值原样传给隧道：
    proto   原型 v60。默认目录为 target-sim/release，可用环境变量 WWG_PROTO 指定
    wwg     正式程序，启动方式见 Wwg 类
    bare    不用隧道，直接在链路上跑

多个对象逐项交替运行：云服务器自身的速度前后能差一成以上，不能拿不同时间的结果相减。
核心 2、3 各跑隧道一端，0、1 跑模拟器、iperf3 和本脚本；同时编译别的东西会使结果偏低，见结果里的 machine_cores 和 sim_late_ms。
"""
import argparse
import contextlib
import fcntl
import itertools
import json
import os
import re
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import unicodedata
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/net"))
import lab  # noqa: E402

INNER = ("10.8.0.1", "10.8.0.2")
LOCK = "/tmp/wwg-lock"  # 与原型的脚本共用，保证同一时刻只有一项在跑


# ---- 被测对象 ----


class Proto:
    """原型 v60。统计文件每 0.5 秒一行文本，都是累计值。"""

    dir = Path(os.environ.get("WWG_PROTO") or ROOT / "target-sim/release")
    exe = "tunnel"

    @staticmethod
    def args(ns, local, peer, side, stats, paths, opts):
        return [ns, ",".join(local), ",".join(peer), side, stats, f"paths={paths}", *opts]

    @staticmethod
    def parse(line):
        s, r = ([int(x) for x in m.split(",")] for m in re.findall(r"\[([\d, ]*)\]", line)[:2])
        k = dict(re.findall(r"(\w+)=([\d.]+)", line))
        return dict(src=s[0], repair=s[1], rtx=s[2], drop=s[3], arq=int(k["arq"]), gone=r[4], paths=int(k["n"]),
                    srtt_ms=float(k["srtt"]), min_rtt_ms=float(k["min"]))


class Wwg:
    """正式程序。启动方式：

        wwg bench-node --netns 名称 --local A[,A2] --peer B[,B2] --side 0|1 --tun wg0 --stats 文件 [--paths N] [--set 键=值 …]

    两端用固定测试密钥，不需要控制器。它建立名为 wg0 的 TUN 网卡；地址、MTU 和启用由本脚本设置。
    统计文件每 0.5 秒追加一行 JSON，除最后三项外都是启动以来的累计值：
        src 发出的源包  repair 发出的修复包  rtx 发出的重传包  drop 入口排队时丢弃的包
        arq 收到的包里靠重传补上的个数，即 FEC 未能恢复的  gone 最终没有补上的个数
        paths 正在使用的承载数  srtt_ms 平滑往返  min_rtt_ms 测到的最小往返
    """

    dir = lab.BIN
    exe = "wwg"

    @staticmethod
    def args(ns, local, peer, side, stats, paths, opts):
        return ["bench-node", "--netns", ns, "--local", ",".join(local), "--peer", ",".join(peer), "--side", side, "--tun", "wg0",
                "--stats", stats, "--paths", paths, *(x for o in opts for x in ("--set", o))]

    parse = staticmethod(json.loads)


class Subject:
    def __init__(self, spec):
        head, *self.opts = spec.split()
        kind, _, path = head.partition("@")
        if kind not in ("proto", "wwg", "bare"):
            raise SystemExit(f"没有这个对象：{kind}")
        self.label, self.kind = spec, {"proto": Proto, "wwg": Wwg, "bare": None}[kind]
        if self.kind:
            self.path = Path(path or self.kind.dir) / self.kind.exe
            if not self.path.exists():
                raise SystemExit(f"没有 {self.path}，先编译，或写成 {kind}@目录")


class Node:
    """隧道的一端。"""

    def __init__(self, subject, ns, peer, side, links, paths, opts, dir):
        self.kind, self.stats, self.err = subject.kind, f"{dir}/stats{side}", f"{dir}/err{side}"
        args = self.kind.args(ns.name, ns.ip4[:links], peer.ip4[:links], side, self.stats, paths, opts + subject.opts)
        with open(self.err, "w") as err:
            self.proc = ns.spawn(subject.path, *args, cpu=2 + side, stdout=err, stderr=err)
        self.ns, self.side = ns, side

    def ready(self):
        wait(lambda: self.alive() and inside(self.proc, self.ns) and "wg0:" in Path(f"/proc/{self.proc.pid}/net/dev").read_text(), "隧道没有建立网卡 wg0")
        self.ns.ip("link set wg0 mtu 1420 txqueuelen 10000 up", f"addr add {INNER[self.side]}/24 dev wg0")

    def alive(self):
        if self.proc.poll() is not None:
            raise lab.LabError(f"隧道 {'ab'[self.side]} 端已退出：{Path(self.err).read_text()[-600:]}")
        return True

    def sample(self):
        lines = Path(self.stats).read_text().splitlines() if os.path.exists(self.stats) else []
        return self.kind.parse(lines[-1]) if lines else {}

    def cpu(self):
        """用过的处理器时间，秒，各线程合计。"""
        return sum(int(f.read_text().split()[0]) for f in Path(f"/proc/{self.proc.pid}/task").glob("*/schedstat")) / 1e9

    def peak_mb(self):
        return int(re.search(r"VmHWM:\s+(\d+)", Path(f"/proc/{self.proc.pid}/status").read_text())[1]) / 1024


def inside(proc, ns):
    """程序是否已进入命名空间；在那之前从 /proc 看到的是本机的网卡和端口。"""
    return os.path.samefile(f"/proc/{proc.pid}/ns/net", lab.NETNS / ns.name)


def wait(ok, what, limit=5):
    end = time.monotonic() + limit
    while not ok():
        if time.monotonic() > end:
            raise lab.LabError(what)
        time.sleep(0.02)


# ---- 小流量 ----


class Probe:
    """小包往返：每 10 ms 一个 200 字节的 UDP 包，对方原样送回。
    到达时刻用内核记下的，并扣去对方处理的时间，因此不受两端程序何时被调度影响。"""

    PORT = 7001

    def __init__(self, a, b, target):
        self.sent, self.back, self.stop = {}, {}, False
        self.far, self.near = b.socket(socket.AF_INET, socket.SOCK_DGRAM), a.socket(socket.AF_INET, socket.SOCK_DGRAM)
        for s in (self.far, self.near):
            s.setsockopt(socket.SOL_SOCKET, 35, 1)  # SO_TIMESTAMPNS
            s.settimeout(0.5)
        self.far.bind((target, self.PORT))
        self.near.connect((target, self.PORT))
        self.threads = [threading.Thread(target=f, daemon=True) for f in (self.echo, self.receive, self.send)]
        for t in self.threads:
            t.start()

    def packets(self, s):
        while not self.stop:
            try:
                d, extra, _, who = s.recvmsg(2048, 64)
            except (TimeoutError, OSError):  # 链路断开时会收到 ICMP 错误
                continue
            sec, ns = (int.from_bytes(extra[0][2][i:i + 8], sys.byteorder) for i in (0, 8))
            yield d, sec * 10**9 + ns, who

    def echo(self):
        for d, at, who in self.packets(self.far):
            self.far.sendto(d[:16] + at.to_bytes(8) + time.time_ns().to_bytes(8) + d[32:], who)

    def receive(self):
        for d, at, _ in self.packets(self.near):
            seq, start, came, left = (int.from_bytes(d[i:i + 8]) for i in (0, 8, 16, 24))
            self.back[seq] = ((came - start + at - left) / 1e6, at / 1e9)

    def send(self):
        for seq in itertools.count():
            if self.stop:
                return
            now = time.time_ns()
            self.sent[seq] = now / 1e9
            try:
                self.near.send(seq.to_bytes(8) + now.to_bytes(8) + bytes(184))
            except OSError:
                pass
            time.sleep(0.01)

    def result(self, start, end):
        """start 到 end 之间发出的包。gap 为连续收不到回音的最长时间。"""
        time.sleep(0.5)
        want = [q for q, t in list(self.sent.items()) if start <= t < end]  # 发送线程还在往里加，先复制
        got = [self.back[q] for q in want if q in self.back]
        at = [start, *sorted(t for _, t in got), end]
        rtt = [r for r, _ in got]
        return dict(p50=quantile(rtt, 0.5), p99=quantile(rtt, 0.99), min=min(rtt, default=None), sent=len(want), lost=len(want) - len(got),
                    gap_ms=max((q - p for p, q in itertools.pairwise(at)), default=0) * 1e3)

    def close(self):
        """停下线程、关闭套接字；套接字开着，命名空间就不会消失。"""
        self.stop = True
        for t in self.threads:
            t.join()
        self.far.close()
        self.near.close()


class Short:
    """短连接：新建 TCP，上传 100 KB，等一个字节的确认。"""

    SIZE, PORT = 100_000, 7002

    def __init__(self, a, b, target):
        self.a, self.target, self.took, self.failed, self.stop = a, target, [], 0, False
        self.listener = b.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind((target, self.PORT))
        self.listener.listen(64)
        self.threads = [threading.Thread(target=f, daemon=True) for f in (self.serve, self.run)]
        for t in self.threads:
            t.start()

    def serve(self):
        while True:
            try:
                c, _ = self.listener.accept()
            except OSError:
                return
            c.settimeout(20)
            with c:
                try:
                    left = self.SIZE
                    while left > 0 and (d := c.recv(65536)):
                        left -= len(d)
                    c.sendall(b"k")
                    c.recv(1)
                except OSError:
                    pass

    def run(self):
        while not self.stop:
            t = time.monotonic()
            with self.a.socket() as c:
                c.settimeout(20)
                try:
                    c.connect((self.target, self.PORT))
                    c.sendall(bytes(self.SIZE))
                    ok = c.recv(1)
                except OSError:
                    ok = b""
                if ok:
                    self.took.append((time.monotonic() - t) * 1e3)
                else:
                    self.failed += 1
            time.sleep(0.05)

    def result(self):
        self.stop = True
        self.threads[1].join()
        return dict(p50=quantile(self.took, 0.5), p95=quantile(self.took, 0.95), n=len(self.took), failed=self.failed)

    def close(self):
        self.stop = True
        self.listener.shutdown(socket.SHUT_RDWR)  # 让等待连接的线程返回
        self.listener.close()


def quantile(v, q):
    return sorted(v)[min(len(v) - 1, int(q * len(v)))] if v else None


# ---- 场景 ----


def loss_of(text):
    p, _, b = str(text).partition("b")
    return dict(loss=float(p), burst=float(b or 1))


def scenes(o):
    """各场景的条件。每项：links 链路参数，cc 内层各条大流的算法，paths 最多几条承载，opts 传给隧道的选项，其余见 measure。"""
    pick = lambda given, default: given or default.split(",")
    buf = "" if o.buf == 1 else f"缓冲 {o.buf:g} 倍"

    def grid(rtts, losses, ccs):
        return itertools.product(pick(o.rtt, rtts), pick(o.loss, losses), pick(o.cc, ccs))

    def case(scene, links, cc, paths=1, **more):
        l = links[0]
        name = [f"{l['rate']:g}M" if l.get("rate") else "", f"每流{l['flow']:g}M" if l.get("flow") else "", f"{len(links)} 条" if len(links) > 1 else "",
                f"{2 * l['delay']:g}ms", f"{l['loss']:g}%" + (f" 连丢 {l['burst']:g}" if l["burst"] > 1 else ""), "+".join(cc), buf, more.pop("note", "")]
        return dict(scene=scene, name=" ".join(filter(None, name)), links=links, cc=cc, paths=paths, **more)

    def one(rtt, loss, rate=None, **more):
        rate = o.rate if rate is None else rate
        return dict(rate=rate, delay=float(rtt) / 2, buf=o.buf, **loss_of(loss), **more)

    def tun():
        for r, p, c in grid("10,50,200", "0,1,5,10,5b5", "cubic,bbr"):
            yield case("tun", [one(r, p)], [c])

    def multi():
        for f, (r, p, c) in itertools.product(pick(o.flow, "1,5,10,20,50,100"), grid("50", "0,1,5,5b5", "cubic,bbr")):
            yield case("multi", [one(r, p, rate=0, flow=float(f))], [c], paths=256, warm=3, omit=3)

    def burst():
        for r, p, c in grid("50", "1b5,5b5,5b20,10b10", "cubic,bbr"):
            yield case("burst", [one(r, p)], [c])

    def flap():
        for f, p, c in ((50, 5, "bbr"), (5, "5b5", "bbr"), (1, "5b5", "cubic"), (100, 1, "cubic"), (20, 0, "bbr"), (10, 10, "cubic")):
            yield case("flap", [one(50, p, rate=0, flow=f)], [c], paths=256, warm=3, omit=3, opts=["flap=0.1"], note="反复切换")
        for r, p, c in grid("50", "1,5b5", "cubic,bbr"):
            yield case("flap", [one(r, p, rate=o.rate / 2), one(r, p, rate=o.rate / 2)], [c], paths=2, cut=(1, 3), note="断一条")

    def start():
        for r, p, c in grid("50", "0,10", "cubic"):
            yield case("start", [one(r, p)], [c], warm=1, gap=1, omit=0, time=2, tail=1)

    def share():
        for m, (r, p, c) in itertools.product((100, o.rate), grid("50", "0,5", "cubic,bbr")):
            yield case("share", [one(r, p, rate=m, flow=0)], [c], paths=256, note="共用")

    def owd():
        for stall in (False, True):
            for r, p, c in grid("10", "0", "cubic"):
                yield case("owd", [one(r, p)], [c], stall=stall, note="暂停接收端" if stall else "")

    def mix():
        plain = [(50, 0, o.rate, None), (50, 5, o.rate, None), (200, 5, o.rate, None), (50, 1, 100, None), (50, "5b5", 0, 5), (50, 1, 0, 10), (50, 5, 0, 50)]
        for (r, p, m, f), c in itertools.product(plain, pick(o.cc, "bbr,bbr+cubic")):
            yield case("mix", [one(r, p, rate=m, **({"flow": f} if f else {}))], c.split("+"), paths=256 if f else 1, short=True)

    return dict(tun=tun, multi=multi, burst=burst, flap=flap, start=start, share=share, owd=owd, mix=mix)


# ---- 单次测量 ----


def listening(proc, port):
    """程序所在的命名空间里，端口是否已在监听。"""
    text = "".join(Path(f"/proc/{proc.pid}/net/{f}").read_text() for f in ("tcp", "tcp6") if os.path.exists(f"/proc/{proc.pid}/net/{f}"))
    return re.search(rf":{port:04X} [0-9A-F]+:0000 0A ", text)


def machine_cpu():
    v = [int(x) for x in Path("/proc/stat").read_text().split("\n", 1)[0].split()[1:9]]
    return (sum(v) - v[3] - v[4]) / os.sysconf("SC_CLK_TCK")


def measure(case, subject, seed, o):
    """先用 BBR 预热 warm 秒，让隧道学到带宽；停 gap 秒排空队列；再跑 omit + time 秒，只统计后 time 秒。"""
    get = lambda k: case.get(k, getattr(o, k))
    warm, gap, omit, length = get("warm"), get("gap"), get("omit"), get("time")
    n = len(case["links"])
    r = dict(scene=case["scene"], name=case["name"], subject=subject.label, seed=seed)
    with tempfile.TemporaryDirectory(prefix="wwg-bench") as dir, lab.Lab() as l, contextlib.ExitStack() as closing:
        a, b, links = l.pair(*({**x, "seed": seed * 10 + k if n > 1 else seed} for k, x in enumerate(case["links"])))
        nodes, target = [], b.ip4[0]
        if subject.kind:
            opts = case.get("opts", [])
            nodes = [Node(subject, *x, i, n, case["paths"], opts, dir) for i, x in enumerate(((a, b), (b, a)))]
            for x in nodes:
                x.ready()
            target = INNER[1]
            time.sleep(0.3)
        quiet = dict(stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        servers = [b.spawn("iperf3", "-s", "-p", 5201 + i, "-i", 0.25, "-J", **quiet) for i in range(len(case["cc"]))]
        for i, s in enumerate(servers):
            wait(lambda: s.poll() is None and inside(s, b) and listening(s, 5201 + i), "iperf3 没有启动")
        iperf = ["timeout", max(warm, omit + length) + 30, "iperf3", "-c", target]
        if warm:
            if a.spawn(*iperf, "-C", "bbr", "-t", warm, **quiet).wait():
                raise lab.LabError("预热失败，隧道没有学到带宽")
            time.sleep(gap)
        probe, short = closing.enter_context(contextlib.closing(Probe(a, b, target))), None
        flows = [a.spawn(*iperf, "-p", 5201 + i, "-C", c, "-t", length, "-O", omit, "-i", 0.25, "-J", "--get-server-output", stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
                 for i, c in enumerate(case["cc"])]
        begin = time.monotonic() + omit
        # 统计文件每 0.5 秒才更新一次，等第一批数据进去
        time.sleep(max(omit, 0.05))
        if case.get("short"):
            short = closing.enter_context(contextlib.closing(Short(a, b, target)))
        [x.stats() for x in links]
        start, first, cpu = time.time(), [x.sample() for x in nodes], [x.cpu() for x in nodes]
        busy, machine = time.monotonic(), machine_cpu()
        before = [x.stats()["ab"] for x in links]
        if "cut" in case:
            for at, f in zip(case["cut"], (links[0].down, links[0].up)):
                time.sleep(max(0, begin + at - time.monotonic()))
                f()
        while (left := begin + length - time.monotonic()) > 0:
            if case.get("stall") and nodes:
                nodes[1].proc.send_signal(signal.SIGSTOP)
                time.sleep(0.005)
                nodes[1].proc.send_signal(signal.SIGCONT)
                left = 0.15
            time.sleep(min(left, 1))
        for x in nodes:
            x.alive()
        busy = time.monotonic() - busy
        after = [x.stats()["ab"] for x in links]
        r["machine_cores"] = round((machine_cpu() - machine) / busy, 2)  # 整台机器忙碌的核心数，用来看有没有别的程序在跑
        r["cpu"] = [round((x.cpu() - c) / busy, 3) for x, c in zip(nodes, cpu)]
        last = [x.sample() for x in nodes]
        r["probe"] = probe.result(start, time.time())
        if short:
            r["short_ms"] = short.result()
        r["rss_mb"] = [round(x.peak_mb()) for x in nodes]
        flow_results(r, case, [f.communicate()[0] for f in flows], omit)
        d = lambda k: sum(y[k] - x[k] for x, y in zip(before, after))
        r["loss_link"] = (d("lost") + d("overflow") + d("cut") + d("missed")) / max(1, d("received") + d("missed"))
        r["queue_ms"] = max(((y["queue_ms"] or {}).get("p50", 0) for y in after))
        # 模拟器自己晚了多久；明显大于 1 ms 时，说明它没有得到足够的处理器时间，这次结果不可信
        r["sim_late_ms"] = max(((y["late_ms"] or {}).get("p99", 0) for y in after))
        r["sim_missed"] = d("missed")  # 模拟器来不及取的包，同样说明结果不可信
        if nodes:
            if not all(last):
                raise lab.LabError("隧道没有写出统计")
            # 不预热时，开始测量那一刻可能还没有第一份统计
            s, t = ({k: q[k] - p.get(k, 0) for k in ("src", "repair", "rtx", "drop", "arq", "gone")} for p, q in zip(first, last))
            src = max(1, s["src"])
            r |= dict(loss_fec=t["arq"] / src, loss_final=t["gone"] / src, repair=s["repair"] / src, rtx=s["rtx"] / src, drop=s["drop"] / src,
                      paths=last[0]["paths"], srtt_ms=last[0]["srtt_ms"], min_rtt_ms=[x["min_rtt_ms"] for x in last])
        for x in nodes:
            x.alive()
            if "panicked" in Path(x.err).read_text():
                raise lab.LabError("隧道内部出错：" + Path(x.err).read_text()[-600:])
    return r


def flow_results(r, case, outputs, omit):
    r["flows"] = []
    for c, text in zip(case["cc"], outputs):
        d = json.loads(text or "{}")
        if "sum_received" not in d.get("end", {}):
            raise lab.LabError(f"iperf3 失败：{d.get('error', '没有结果')}")
        v = [x["streams"][0] for x in d["intervals"] if not x["sum"]["omitted"]]
        # 曲线用接收端的：发送端记的是写进套接字缓冲的速度，起步时会超过链路带宽。最后不足一格的零头不要。
        rates = [x["sum"]["bits_per_second"] / 1e6 for x in d["server_output_json"]["intervals"] if not x["sum"]["omitted"] and x["sum"]["seconds"] > 0.2]
        r["flows"].append(dict(cc=c, mbps=d["end"]["sum_received"]["bits_per_second"] / 1e6, rtt_ms=statistics.fmean(x["rtt"] for x in v) / 1e3,
                               retransmits=sum(x["retransmits"] for x in v), curve=[round(x) for x in rates]))
    # 起步场景只看最后一段的速率
    tail = int(case.get("tail", 0) / 0.25)
    r["mbps"] = sum(statistics.fmean(f["curve"][-tail:]) if tail else f["mbps"] for f in r["flows"])


# ---- 输出 ----


def width(s):
    return sum(2 if unicodedata.east_asian_width(c) in "WF" else 1 for c in s)


COLUMNS = {
    "场景": lambda v: v[0]["scene"],
    "条件": lambda v: v[0]["name"],
    "对象": lambda v: v[0]["subject"],
    "Mbps": lambda v: "%.0f" % mean(v, "mbps") + ("（%.0f–%.0f）" % (min(x["mbps"] for x in v), max(x["mbps"] for x in v)) if len(v) > 1 else ""),
    "小包中位/P99 ms": lambda v: both(v, lambda x: (x["probe"]["p50"], x["probe"]["p99"]), "%.1f"),
    "链路丢包": lambda v: "%.2f%%" % (100 * mean(v, "loss_link")),
    "FEC 后": lambda v: "%.1e" % mean(v, "loss_fec") if "loss_fec" in v[0] else "-",
    "最终": lambda v: "%.1e" % max(x["loss_final"] for x in v) if "loss_final" in v[0] else "-",
    "冗余": lambda v: "%.1f%%" % (100 * mean(v, "repair")) if "repair" in v[0] else "-",
    "CPU 发/收": lambda v: both(v, lambda x: x["cpu"], "%.2f"),
    "内存 MB": lambda v: both(v, lambda x: x["rss_mb"], "%.0f", max),
    "承载": lambda v: "/".join(str(x["paths"]) for x in v) if "paths" in v[0] else "-",
    "其他": lambda v: other(v),
}


def mean(v, k):
    return statistics.fmean(x[k] for x in v)


def both(v, get, fmt, merge=statistics.fmean):
    cols = [[y for y in c if y is not None] for c in zip(*(get(x) for x in v))]
    return "/".join(fmt % merge(c) if c else "-" for c in cols) or "-"


def other(v):
    out, lost = [], sum(x["probe"]["lost"] for x in v)
    if lost:
        out.append(f"小包丢 {lost}")
    if v[0]["scene"] == "flap":
        out.append("最长中断 %.0f ms" % max(x["probe"]["gap_ms"] for x in v))
    if v[0]["scene"] == "owd" and "min_rtt_ms" in v[0]:
        out.append("测到的最小往返 " + both(v, lambda x: x["min_rtt_ms"], "%.1f", min))
    if v[0]["scene"] == "start":
        out += [" ".join(map(str, x["flows"][0]["curve"])) for x in v]
    if "short_ms" in v[0]:
        out.append("100KB " + both(v, lambda x: (x["short_ms"]["p50"], x["short_ms"]["p95"]), "%.0f") + " ms")
        if failed := sum(x["short_ms"].get("failed", 0) for x in v):
            out.append(f"短连接失败 {failed}")
        out.append("大流 " + " ".join("%s %.0f/%.0fms" % (f["cc"], f["mbps"], f["rtt_ms"]) for f in v[0]["flows"]))
    late = max(x["sim_late_ms"] for x in v)
    if late > 2:
        out.append(f"模拟器晚了 {late:.1f} ms")
    if missed := sum(x.get("sim_missed", 0) for x in v):
        out.append(f"模拟器漏收 {missed} 个包")
    return "；".join(out)


def table(records):
    groups = {}
    for x in records:
        groups.setdefault((x["scene"], x["name"], x["subject"]), []).append(x)
    rows = [list(COLUMNS)]
    for k, v in groups.items():
        good = [x for x in v if "error" not in x]
        if good:
            rows.append([f(good) for f in COLUMNS.values()])
        if len(good) < len(v):
            rows.append([*k, f"{len(v) - len(good)} 次失败"] + [""] * (len(COLUMNS) - 4))
    size = [max(width(r[i]) for r in rows) for i in range(len(COLUMNS))]
    for r in rows:
        print("  ".join(c + " " * (w - width(c)) for c, w in zip(r, size)).rstrip())


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    items = lambda s: s.split(",")
    p.add_argument("scenes", type=items, help="场景，逗号隔开；all 为全部；table 为重新打印结果文件")
    p.add_argument("files", nargs="*")
    p.add_argument("-s", "--subject", action="append", help="被测对象，可重复；默认 proto")
    p.add_argument("-n", "--repeat", type=int, default=1, help="重复次数，种子依次加一")
    p.add_argument("--seed", type=int, default=1)
    for k, what in (("rtt", "往返时延，毫秒"), ("loss", "丢包"), ("cc", "内层算法"), ("flow", "每流上限，Mbps")):
        p.add_argument(f"--{k}", type=items, help=f"只测这些{what}，逗号隔开")
    p.add_argument("--only", default="", help="只测名称符合这个正则表达式的条件")
    p.add_argument("--rate", type=float, default=1000, help="总带宽，Mbps；默认 1000")
    p.add_argument("--buf", type=float, default=1, help="链路缓冲，带宽时延积的倍数；默认 1")
    for k, d in (("warm", 2), ("gap", 0.5), ("omit", 2), ("time", 5)):  # 除 gap 外由 iperf3 计时，它只认整数，遇到 0.5 会一直跑下去
        p.add_argument(f"--{k}", type=type(d), default=d, help=f"秒，默认 {d}；场景另有规定时以场景为准")
    p.add_argument("--out", help="结果文件，每次运行追加一行 JSON；默认 target/bench/时间.jsonl")
    p.add_argument("--list", action="store_true", help="只列出条件")
    o = p.parse_args()
    if o.scenes == ["table"]:
        return table([json.loads(x) for f in o.files for x in open(f)])
    known = scenes(o)
    names = list(known) if o.scenes == ["all"] else o.scenes
    if o.files or set(names) - set(known):
        p.error("没有这个场景：" + " ".join([*o.files, *(set(names) - set(known))]))
    subjects = [Subject(s) for s in o.subject or ["proto"]]
    # 相同的条件可能出现在几个场景里，各测各的。没有隧道时，切换承载的条件没有意义。
    todo = [(c, s, o.seed + i) for i in range(o.repeat) for n in names for c in known[n]() if re.search(o.only, c["name"]) for s in subjects if s.kind or not c.get("opts")]
    if o.list:
        for c, s, seed in todo:
            print(c["scene"], c["name"], s.label, seed)
        return
    out = Path(o.out or ROOT / "target/bench" / time.strftime("%Y%m%d-%H%M%S.jsonl"))
    out.parent.mkdir(parents=True, exist_ok=True)
    os.sched_setaffinity(0, {0, 1})
    # 提高优先级，连同之后启动的程序一起，少受机器上其他程序影响。内核按会话分组调度时，要改的是整组的优先级。
    os.setpriority(os.PRIO_PROCESS, 0, -15)
    if os.path.exists("/proc/self/autogroup"):
        Path("/proc/self/autogroup").write_text("-15")
    signal.signal(signal.SIGTERM, signal.default_int_handler)  # 与 Ctrl-C 一样收尾
    done = []
    with open(LOCK, "w") as lock, open(out, "a") as f:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            for i, (c, s, seed) in enumerate(todo, 1):
                t = time.monotonic()
                try:
                    r = measure(c, s, seed, o)
                    text = "%.0f Mbps" % r["mbps"]
                except Exception as e:  # 一次出错不影响其余各项，但必须记下来
                    if not isinstance(e, lab.LabError):
                        traceback.print_exc()
                    r = dict(scene=c["scene"], name=c["name"], subject=s.label, seed=seed, error=str(e) if isinstance(e, lab.LabError) else repr(e))
                    text = "失败：" + r["error"]
                done.append(r)
                f.write(json.dumps(r, ensure_ascii=False) + "\n")
                f.flush()
                print(f"[{i}/{len(todo)}] {c['scene']} {c['name']} [{s.label}] 种子 {seed}：{text}（{time.monotonic() - t:.0f} 秒）", file=sys.stderr, flush=True)
        except KeyboardInterrupt:
            print("中断", file=sys.stderr)
    table(done)
    print(f"原始数据：{out}")
    if len(done) < len(todo) or any("error" in r for r in done):
        sys.exit(1)


if __name__ == "__main__":
    main()
