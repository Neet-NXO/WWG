"""在 lab.py 的拓扑里运行正式程序：一个控制器和若干成员。供 test_mesh.py 使用，也可以交互式使用。

    with Lab() as lab, Mesh(lab, node="target/debug") as m:
        net = lab.inet()
        m.control(net.site("ctl").hosts[0], tcp=8443)
        a = m.join(net.site("a", nat=3).hosts[0], "a")
        b = m.join(net.site("b", nat=4).hosts[0], "b")
        a.ping(b); a.status(); a.wwg("test", "b", "--json")
"""
import http.client
import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import time
from pathlib import Path

from lab import NETNS, ROOT, LabError
from lab import run as sh

NODE = Path(os.environ.get("WWG_NODE") or ROOT / "target/release")


def until(what, f, seconds=20.0, step=0.1):
    """反复检查，直到 f 返回真值。"""
    end = time.monotonic() + seconds
    while True:
        r = f()
        if r:
            return r
        if time.monotonic() > end:
            raise LabError(f"等了 {seconds:g} 秒仍未做到：{what}")
        time.sleep(step)


class Service:
    """一个后台服务和操作它的命令行。role 为空是成员，另有 ctl 和 relay。"""

    def __init__(self, mesh, ns, name, role=""):
        self.mesh, self.ns, self.name, self.exe = mesh, ns, name, [mesh.node / "wwg", *role.split()]
        self.main = self.exe  # 后台服务是哪个程序
        self.dir = mesh.dir / name
        self.dir.mkdir()
        self.args = ["--state", self.dir / "state", "--socket", self.dir / "sock"]
        # 程序会改写 DNS 设置。ip netns exec 会把这个文件挂到 /etc/resolv.conf，不碰本机的。
        etc = Path("/etc/netns") / ns.name
        etc.mkdir(parents=True, exist_ok=True)
        (etc / "resolv.conf").write_text("nameserver 192.0.2.53\n")
        mesh.etc.add(etc)
        self.resolv = etc / "resolv.conf"
        self.log, self.proc = self.dir / "log", None

    def start(self, env=None):
        (self.dir / "sock").unlink(missing_ok=True)  # 被强制结束时会留下
        with open(self.log, "a") as f:
            self.proc = self.ns.spawn(*self.main, "up", *self.args, stdout=f, stderr=f, env={**os.environ, "RUST_BACKTRACE": "1", **(env or {})})
        until(f"{self.name} 启动", lambda: self.alive() and (self.dir / "sock").exists())

    def front(self, *cmd):
        """在前台运行 wwg listen 或 connect，返回它说准备好了之后的输出。"""
        with open(self.log, "a") as f:
            at = f.tell()
            self.proc = self.ns.spawn(*self.exe, *cmd, *self.args, stdout=f, stderr=f, env={**os.environ, "RUST_BACKTRACE": "1"})
        out = lambda: self.log.read_text()[at:]
        until(f"{self.name} 准备好", lambda: "正在前台运行" in out() or not self.alive())
        return out()

    def alive(self):
        if self.proc.poll() is not None:
            raise LabError(f"{self.name} 已退出（{self.proc.returncode}）：{self.log.read_text()[-3000:]}")
        return True

    def stop(self, sig=15):
        self.proc.send_signal(sig)
        return self.proc.wait(10)

    def wwg(self, *cmd, ok=True):
        r = subprocess.run([str(x) for x in (*self.exe, *cmd, *self.args)], capture_output=True, text=True, timeout=120)
        if ok and r.returncode:
            raise LabError(f"{self.name}：{' '.join(map(str, cmd))}：{r.stderr.strip()}\n{self.log.read_text()[-2000:]}")
        return r.stdout.strip() if ok else r

    def usage(self):
        """占用的内存（KB）和累计的处理器时间（秒）。"""
        pid = self.pid()
        kb = int(re.search(r"VmRSS:\s+(\d+)", Path(f"/proc/{pid}/status").read_text())[1])
        f = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
        return kb, (int(f[11]) + int(f[12])) / os.sysconf("SC_CLK_TCK")

    def effort(self):
        """各线程合计用过的处理器时间（秒，精确到纳秒）和醒来的次数。"""
        tasks = list(Path(f"/proc/{self.pid()}/task").iterdir())
        cpu = sum(int((t / "schedstat").read_text().split()[0]) for t in tasks) / 1e9
        return cpu, sum(int(re.search(r"\nvoluntary_ctxt_switches:\s+(\d+)", (t / "status").read_text())[1]) for t in tasks)

    def pid(self):
        # ip netns exec 直接换成目标程序，进程号不变。
        return self.proc.pid


class Member(Service):
    def status(self):
        return json.loads(self.wwg("status", "--json"))

    def addr(self, v6=False):
        return next(a for a in self.status()["me"]["addrs"] if (":" in a) == v6)

    def peer(self, other):
        """本机看到的另一个成员。"""
        name = other if isinstance(other, str) else other.name
        return next((m for m in self.status().get("members", []) if m["name"] == name), None)

    def path(self, other):
        """到另一个成员正在使用的那条路径。没有时为 None。"""
        link = (self.peer(other) or {}).get("link")
        return next((p for p in link["paths"] if p["active"] and not p["dead"]), None) if link else None

    def ping(self, to, count=3, interval=0.2, wait=2, size=56, v6=False, df=False):
        """返回 (收到的个数, 平均往返毫秒)。"""
        to = to.addr(v6) if isinstance(to, Member) else to
        cmd = ["ping", "-n", "-q", "-c", count, "-i", interval, "-W", wait, "-s", size, *(["-M", "do"] if df else []), to]
        r = subprocess.run(["ip", "netns", "exec", self.ns.name, *map(str, cmd)], capture_output=True, text=True)
        got = re.search(r"(\d+) received", r.stdout)
        avg = re.search(r"= [\d.]+/([\d.]+)/", r.stdout)
        return int(got[1]) if got else 0, float(avg[1]) if avg else None

    def reach(self, to, seconds=6, **kw):
        """直到能 ping 通，返回用了多少秒。"""
        t = time.monotonic()
        until(f"{self.name} ping 通 {getattr(to, 'name', to)}", lambda: self.ping(to, count=1, wait=1, **kw)[0], seconds)
        return time.monotonic() - t


class Control(Service):
    def console(self, password="correct horse 9"):
        """在控制台里建立管理员并登录。"""
        web = Web(self.ns)
        code = re.search(r"setup#code=(\w+)", self.wwg("web"))[1]
        web("POST", "/setup", {"email": "admin@example.com", "password": password, "setup_code": code})
        web.login(password)
        return web

    def code(self, *args):
        return self.wwg("code", *args)

    def members(self):
        return json.loads(self.wwg("members", "--json"))["members"]


class Web:
    """在一台主机上用控制台的接口：记住登录，出错时带上应答里的说明。"""

    def __init__(self, ns, port=9180):
        self.ns, self.port, self.cookie = ns, port, ""

    def __call__(self, method, path, body=None, ok=True):
        """返回应答的内容；ok 为假时返回 (状态码, 内容)。"""
        status, text = self.raw(method, path, body)
        v = json.loads(text) if text else None
        if ok and status >= 300:
            raise LabError(f"{method} {path}：{status} {v}")
        return v if ok else (status, v)

    def raw(self, method, path, body=None):
        """返回 (状态码, 原样的内容)。"""
        c = http.client.HTTPConnection("127.0.0.1", self.port)
        c.sock = self.ns.socket(socket.AF_INET, socket.SOCK_STREAM)
        c.sock.settimeout(20)
        c.sock.connect((c.host, c.port))
        head = {"X-WWG": "1", "Cookie": self.cookie, "Content-Type": "application/json"}
        c.request(method, "/api" + path, None if body is None else json.dumps(body), head)
        r = c.getresponse()
        text = r.read()
        c.close()
        if r.headers.get("Set-Cookie"):
            self.cookie = r.headers["Set-Cookie"].split(";")[0]
        return r.status, text

    def events(self, path, seconds=20):
        """打开一个推送，逐个给出 (事件名, 内容)，直到对方关闭或到时。不再要时关掉这个生成器即可断开。"""
        with self.ns.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(seconds)
            s.connect(("127.0.0.1", self.port))
            s.sendall(f"GET /api{path} HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: {self.cookie}\r\nAccept: text/event-stream\r\n\r\n".encode())
            end, name = time.monotonic() + seconds, None
            for line in s.makefile("r", encoding="utf-8", newline="\n"):
                key, _, value = line.strip().partition(": ")
                if key == "event":
                    name = value
                elif key == "data":
                    yield name, json.loads(value)
                if time.monotonic() > end:
                    return

    def login(self, password, email="admin@example.com", ok=True):
        return self("POST", "/wwg/login", {"email": email, "password": password}, ok)

    def peer(self, name):
        """控制台里的一台设备，没有时为 None。"""
        return next((p for p in self("GET", "/peers") if p["name"] == name), None)


class Mesh:
    def __init__(self, lab, node=None):
        self.lab, self.node, self.etc = lab, Path(node or NODE).resolve(), set()
        self.ctl, self.members, self.disk = None, {}, None

    def __enter__(self):
        self.dir = Path(tempfile.mkdtemp(prefix="wwg-mesh-"))
        return self

    def __exit__(self, kind, *_):
        for s in [self.ctl, *self.members.values()]:
            if s and s.proc:
                if s.proc.poll() is None:
                    s.proc.kill()
                    s.proc.wait()
                # 备份写在本机真正的 /etc 里；强制结束的（检查里也会这样做）要替它删掉。
                for f in Path("/etc").glob(f"resolv.conf.wwg-*@{(NETNS / s.ns.name).stat().st_ino}"):
                    f.unlink()
        if self.disk:
            sh("umount", "-l", self.disk)
        if kind and os.environ.get("WWG_KEEP"):
            print("日志保留在", self.dir)
        else:
            shutil.rmtree(self.dir)
        for e in self.etc:
            shutil.rmtree(e, ignore_errors=True)

    def direct(self, ns, name, *cmd):
        """双端直连的一端：在前台运行 wwg listen 或 wwg connect。返回这一端和它的输出。"""
        m = self.members[name] = Member(self, ns, name)
        return m, m.front(*cmd, "--name", name)

    def control(self, ns, *args, tcp=0, tls=0, run=True, disk=None):
        """disk 为状态所在磁盘的大小，例如 "2m"；默认不限。"""
        c = self.ctl = Control(self, ns, "ctl", "ctl")
        if disk:
            self.disk = c.dir / "state"
            self.disk.mkdir()
            sh("mount", "-t", "tmpfs", "-o", f"size={disk},mode=700", "tmpfs", self.disk)
        hosts = [x for a in (*ns.ip4, *ns.ip6) for x in ("--host", a)]
        c.wwg("init", *hosts, "--tcp", tcp, "--tls", tls, *args)
        if run:
            c.start()
        return c

    def member(self, ns, name, role="", **env):
        m = self.members[name] = Member(self, ns, name, role)
        m.start(env)
        return m

    def phone(self, ns, name, **env):
        """像手机应用那样运行的成员：网卡由应用建立，见 crates/wwg-node/examples/phone.rs。"""
        m = self.members[name] = Member(self, ns, name)
        m.main = [self.node / "examples/phone"]
        m.start(env)
        return m

    def join(self, ns, name, *code, role="", **env):
        """启动并加入，默认免批准。"""
        m = self.member(ns, name, role, **env)
        m.wwg("join", self.ctl.code(*(code or ("--auto",))), "--name", name)
        return m
