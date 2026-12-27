#!/usr/bin/env python3
"""在真实的 systemd 里检查安装脚本和 wwg upgrade：安装、组网、升级、换回旧版、备份恢复、卸载。

    dist/build.sh
    sudo python3 tests/install/test_install.py [安装文件目录]      # 默认 target/out

会在本机真的安装和卸载 WWG，所以只在用完就丢的机器或容器里运行；本机已经装有 WWG 时拒绝运行。
"""
import contextlib
import functools
import hashlib
import http.server
import json
import os
import platform
import pty
import re
import select
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import traceback
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BIN, UNITS, LIB = Path("/usr/local/bin"), Path("/etc/systemd/system"), Path("/var/lib")
ALL = ["wwg", "wwg-ctl", "wwg-relay"]
WWG = BIN / "wwg"


def run(*cmd, ok=True, **kw):
    r = subprocess.run([str(c) for c in cmd], text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120, **kw)
    if ok and r.returncode:
        raise AssertionError(f"{' '.join(map(str, cmd))} 返回 {r.returncode}：\n{r.stdout}")
    return r


def until(what, f, seconds=20):
    end = time.monotonic() + seconds
    while True:
        r = f()
        if r:
            return r
        assert time.monotonic() < end, f"等了 {seconds} 秒仍未做到：{what}"
        time.sleep(0.1)


def prop(unit, name):
    return run("systemctl", "show", "-p", name, "--value", unit).stdout.strip()


def active(unit):
    return prop(unit, "ActiveState") == "active"


def ctl(*args):
    return run(WWG, "ctl", *args).stdout


def status(role=()):
    r = run(WWG, *role, "status", "--json", ok=False)
    return json.loads(r.stdout) if r.returncode == 0 else {}


def members():
    """控制器看到的成员：名称 → 是否在线。"""
    return {m["member"]["name"]: m["member"].get("online", False) for m in json.loads(ctl("members", "--json"))["members"]}


RELAY = ("relay",)


def tun():
    """虚拟网卡已经建好，而且带着网络分配的地址。"""
    r = run("ip", "-o", "addr", "show", "dev", "wwg0", ok=False)
    return r.returncode == 0 and any(a in r.stdout for a in (status().get("me") or {}).get("addrs", []))


def online(role=()):
    """已加入，而且和控制器有会话。"""
    v = status(role)
    return v.get("joined") and (v.get("control") or {}).get("link")


class Files:
    """一套安装文件，可以改动其中的程序。"""

    def __init__(self, src, tmp, name):
        self.dir = Path(tmp) / name
        shutil.copytree(src, self.dir)

    def change(self, f, libcs=("gnu", "musl")):
        """用 f 改写包里的程序：参数和结果都是文件内容。"""
        for libc in libcs:
            name = f"wwg-linux-{platform.machine()}-{libc}"
            with tempfile.TemporaryDirectory() as d:
                run("tar", "-xzf", self.dir / f"{name}.tar.gz", "-C", d)
                p = Path(d) / name / "wwg"
                p.write_bytes(f(p.read_bytes()))
                (Path(d) / name / "VERSION").write_text((self.dir / "VERSION").read_text())
                with tarfile.open(self.dir / f"{name}.tar.gz", "w:gz") as t:
                    t.add(Path(d) / name, name)
        self.sum()
        return self

    def renumber(self, number):
        """当成另一个版本：版本号就写在程序里，换成一样长的。"""
        old, commit = (self.dir / "VERSION").read_text().split()
        assert len(number) == len(old)
        (self.dir / "VERSION").write_text(f"{number} {commit}\n")
        return self.change(lambda b: b.replace(f"{old} (".encode(), f"{number} (".encode()).replace(f" {old}".encode(), f" {number}".encode()))

    def sum(self):
        out = [f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n" for p in sorted(self.dir.iterdir()) if p.name != "SHA256SUMS"]
        (self.dir / "SHA256SUMS").write_text("".join(out))


@contextlib.contextmanager
def web(path):
    class Quiet(http.server.SimpleHTTPRequestHandler):
        def log_message(self, *_):
            pass

    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Quiet, directory=str(path)))
    threading.Thread(target=s.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{s.server_port}"
    finally:
        s.shutdown()


def clean_stage():
    left = list(BIN.glob(".wwg-install.*")) + list(UNITS.glob(".wwg*"))
    assert not left, f"留下了临时文件：{left}"


def main():
    src = Path(sys.argv[1] if len(sys.argv) > 1 else ROOT / "target/out").resolve()
    script = src / "install.sh"
    assert os.geteuid() == 0, "需要管理员权限"
    assert Path("/run/systemd/system").is_dir(), "本机没有运行 systemd"
    have = [p for n in ALL for p in (BIN / n, UNITS / f"{n}.service", LIB / n) if p.exists()]
    assert not have, f"本机已经装有 WWG，不在这里测试：{have}"

    tmp = tempfile.mkdtemp(prefix="wwg-install-test-")
    t0 = time.monotonic()

    def step(text):
        print(f"[{time.monotonic() - t0:5.1f}s] {text}", flush=True)

    def install(*args, ok=True, files=src):
        return run("sh", files / "install.sh", *args, ok=ok).stdout

    try:
        step("校验和不对时不安装")
        bad = Files(src, tmp, "bad")
        with open(bad.dir / f"wwg-linux-{platform.machine()}-gnu.tar.gz", "ab") as f:
            f.write(b"x")
        r = run("sh", script, "--from", bad.dir, ok=False)
        assert r.returncode == 1 and "校验和不对" in r.stdout and not (BIN / "wwg").exists(), r.stdout
        clean_stage()

        step("一条命令装好控制器、建立网络：用离线安装包，脚本运行在没有网络的地方")
        with zipfile.ZipFile(src / "wwg-linux-offline.zip") as z:
            z.extractall(tmp)
        (offline,) = Path(tmp).glob("wwg-*-linux")
        out = run("unshare", "--net", "sh", offline / "install.sh", "ctl").stdout
        assert f"从 {offline} 取安装文件" in out and "wwg uninstall" in out, out
        print(out)
        time.sleep(2.5)
        assert not active("wwg-ctl") and prop("wwg-ctl", "NRestarts") == "0", "还没有建立网络，不应反复启动"
        out = install("ctl", "init", "--host", "127.0.0.1", "--tls", "8443")
        print(out)
        assert active("wwg-ctl") and "http://127.0.0.1:9180/" in out and "接下来" not in out and len(json.loads(ctl("codes", "--json"))["codes"]) == 1, "没有给出加入码和网页的网址"
        pid = prop("wwg-ctl", "MainPID")
        assert Path(f"/proc/{pid}").stat().st_uid != 0, "控制器不应以管理员身份运行"
        with urllib.request.urlopen("http://127.0.0.1:9180/", timeout=10) as r:
            assert 'type="module"' in r.read().decode(), "安装包里没有编进网页控制台"

        step("一条命令装好成员和中继、加入网络；已有的服务不受影响")
        code = ctl("code", "--auto").strip()
        out = terminal(["sh", "-c", 'cat "$1" | sh -s -- --from "$2" join --name one', "sh", str(script), str(src)], [code])
        assert "已加入网络" in out, out
        print(out)
        print(run("sh", script, "relay", "join", "-", "--name", "two", input=code).stdout)
        assert prop("wwg-ctl", "MainPID") == pid, "程序没有变，不应重启控制器"
        for n in ALL:
            assert prop(n, "UnitFileState") == "enabled", n
        ctl("relay", "approve", "two")
        until("成员在线", online)
        until("虚拟网卡建好", tun)
        until("中继在线", lambda: online(RELAY))
        ids = status()["id"], status(RELAY)["id"]
        assert not status().get("warnings"), status()["warnings"]
        assert "没有改动" in install() and prop("wwg-ctl", "MainPID") == pid
        clean_stage()

        def pids():
            return {n: prop(n, "MainPID") for n in ("wwg", "wwg-ctl")}

        def version():
            return run(WWG, "--version").stdout.split()[1]

        step("wwg upgrade：只看版本，再升级；停着的服务保持停止，身份不变")
        first = version()
        new = Files(src, tmp, "new").renumber("9.8.7")
        run("systemctl", "stop", "wwg-relay")
        before = pids()
        out = run(WWG, "upgrade", "--check", "--from", new.dir).stdout
        assert "可以换成 9.8.7" in out and version() == first and pids() == before, out
        # 像 GitHub 那样摆放：最新的版本，和按版本号的下载地址。运行的脚本与编译在程序里的只差一个网址。
        site = Path(tmp) / "site"
        (site / "latest/download").mkdir(parents=True)
        shutil.copy(new.dir / "VERSION", site / "latest/download")
        shutil.copytree(new.dir, site / "download/v9.8.7")
        shutil.copytree(src, site / f"download/v{first}")
        with web(site) as url:
            text = re.sub("(?m)^RELEASES=.*", f"RELEASES={url}", script.read_text())

            def upgrade(*args):
                out = run("sh", "-c", text, "wwg upgrade", "--upgrade", *args).stdout
                print(out)
                return out

            upgrade()
            now = pids()
            assert version() == "9.8.7" and all(now[n] not in (before[n], "0") for n in now) and not active("wwg-relay")
            assert "已经是最新版本" in upgrade() and pids() == now
            shutil.copy(src / "VERSION", site / "latest/download")
            assert "没有改动" in upgrade() and version() == "9.8.7", "不应自己换成更旧的"
            upgrade("--version", first)
            assert version() == first
        run("systemctl", "start", "wwg-relay")
        until("成员恢复", online)
        until("中继恢复", lambda: online(RELAY))
        assert ids == (status()["id"], status(RELAY)["id"])
        clean_stage()

        step("新版本里只有成员启动不了：全部换回原来的版本，返回 1")
        shutil.copy(WWG, "/usr/local/lib/wwg-test")
        broken = Files(src, tmp, "broken").change(lambda _: b'#!/bin/sh\n[ "$1" = up ] || exec /usr/local/lib/wwg-test "$@"\n')
        (broken.dir / "VERSION").write_text("9.9.9 broken\n")
        old = WWG.read_bytes()
        r = run(WWG, "upgrade", "--from", broken.dir, ok=False)
        print(r.stdout)
        assert r.returncode == 1 and "已换回" in r.stdout and WWG.read_bytes() == old
        assert all(active(n) for n in ALL)
        until("成员恢复", online)
        clean_stage()

        step("从网址下载；glibc 版运行不了时改用 musl 版")
        old_os = Files(src, tmp, "old-os").change(lambda _: b"#!/bin/sh\nexit 1\n", ["gnu"])
        with web(old_os.dir) as url:
            print(run("sh", "-s", "--", "--from", url, input=script.read_text()).stdout)
        with tarfile.open(src / f"wwg-linux-{platform.machine()}-musl.tar.gz") as t:
            musl = t.extractfile(f"wwg-linux-{platform.machine()}-musl/wwg").read()
        assert WWG.read_bytes() == musl
        until("成员恢复", online)

        step("换文件之后登录断开：脚本仍会做完")
        before = pids()
        p = subprocess.Popen([WWG, "upgrade", "--from", new.dir], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True)
        until("开始换文件", lambda: list(BIN.glob(".wwg-install.*/old-wwg")) or p.poll() is not None)
        p.stdout.close()
        with contextlib.suppress(ProcessLookupError):
            os.killpg(p.pid, signal.SIGHUP)
        now = p.wait(60), pids()
        assert now[0] == 0 and version() == "9.8.7" and all(now[1][n] not in (before[n], "0") for n in before), now
        until("成员恢复", online)
        clean_stage()

        step("备份控制器，卸载后从备份恢复")
        backup = Path(tmp) / "backup.tar.gz"
        run("tar", "-czhf", backup, "--owner=0", "--group=0", "-C", LIB, "wwg-ctl")
        print(run(WWG, "uninstall", "ctl").stdout)
        assert not (UNITS / "wwg-ctl.service").exists() and active("wwg") and (LIB / "wwg-ctl/site.json").exists()
        shutil.rmtree((LIB / "wwg-ctl").resolve())
        (LIB / "wwg-ctl").unlink(missing_ok=True)
        install("ctl")
        run("tar", "-xzf", backup, "-C", LIB)
        run("systemctl", "start", "wwg-ctl")
        assert set(members()) == {"one", "two"}, members()
        until("成员重新连上控制器", lambda: all(members().values()), 60)

        step("由 systemd 转交只有管理员能读的证书")
        # Docker 容器里的 systemd 往往做不到，与 WWG 无关；在真的机器上设 CI=1，就不跳过。
        probe = run("systemd-run", "-q", "--wait", "--pipe", "-p", "DynamicUser=yes", "-p", f"LoadCredential=k:{script}",
                    "sh", "-c", 'cat "$CREDENTIALS_DIRECTORY/k"', ok=False)
        if probe.returncode == 0 or os.environ.get("CI"):
            certificate(tmp)
        else:
            print(f"跳过：本机的 systemd 不能转交文件（{probe.stdout.strip()}）")

        step("卸载：不用安装脚本，不联网；还原网络，保留身份")
        out = run("unshare", "--net", WWG, "uninstall").stdout
        assert "sudo rm -rf /var/lib/wwg" in out and "rm -rf /var/lib/wwg-ctl" not in out, out
        print(out)
        for n in ALL:
            assert not (UNITS / f"{n}.service").exists() and (LIB / n).exists(), n
        assert not WWG.exists()
        assert not Path("/sys/class/net/wwg0").exists(), "网卡还在"

        step("重新安装后仍是原来的成员，然后连身份一起删除")
        install("member", "relay")
        assert ids == (status()["id"], status(RELAY)["id"])
        print(run(WWG, "relay", "uninstall").stdout)
        assert not (UNITS / "wwg-relay.service").exists() and active("wwg")
        out = run(WWG, "uninstall", "--purge").stdout
        assert "wwg-relay 已卸载，身份和设置已删除" in out, "早先卸载过、资料还在的，也要一起删除"
        print(out)
        assert not (LIB / "wwg").exists() and not (LIB / "wwg-relay").exists()
        assert not (LIB / "private/wwg-relay").exists() and (LIB / "wwg-ctl/site.json").exists(), "控制器的私钥不该自动删除"
        assert not WWG.exists()
        clean_stage()

        step("第一次在终端里运行：问清楚用途，照回答设置双端直连")
        out = terminal(["sh", str(script)], ["3", "127.0.0.1"])
        print(out)
        assert "这台机器用来做什么" in out and active("wwg") and status()["me"], out
        print(install("--purge"))
        step("全部通过")
    except BaseException:
        traceback.print_exc()
        for n in ALL:
            print(run("systemctl", "status", "--no-pager", "-n", "0", n, ok=False).stdout)
            print(run("journalctl", "--no-pager", "-n", "30", "-u", n, ok=False).stdout)
        return 1
    finally:
        for n in ALL:
            run("systemctl", "disable", "--now", n, ok=False)
        Path("/usr/local/lib/wwg-test").unlink(missing_ok=True)
        shutil.rmtree(tmp, ignore_errors=True)
    return 0


def terminal(cmd, answers):
    """在一个终端里运行，出现问题时依次回答。"""
    pid, fd = pty.fork()
    if pid == 0:
        os.execvp(cmd[0], cmd)
    out = b""
    with contextlib.suppress(OSError):  # 对方结束后，读终端会报错
        while select.select([fd], [], [], 60)[0] and (got := os.read(fd, 4096)):
            out += got
            if answers and out.endswith("：".encode()):
                os.write(fd, answers.pop(0).encode() + b"\n")
    os.close(fd)  # 还没有结束的，会因为终端关闭而退出，返回值不是 0
    assert os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) == 0, out.decode()
    return out.decode()


def certificate(tmp):
    """按 docs/install.md 的做法重新建立网络，确认控制器用的是给它的证书。"""
    run("systemctl", "stop", "wwg-ctl")
    kept = Path(tmp) / "kept"
    shutil.move((LIB / "wwg-ctl").resolve(), kept)
    (LIB / "wwg-ctl").unlink(missing_ok=True)
    keys = Path(tmp) / "keys"
    keys.mkdir(mode=0o700)
    run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2",
        "-subj", "/CN=vpn.example.test", "-addext", "subjectAltName=DNS:vpn.example.test", "-keyout", keys / "key.pem", "-out", keys / "cert.pem")
    drop = UNITS / "wwg-ctl.service.d"
    drop.mkdir()
    try:
        (drop / "override.conf").write_text(f"[Service]\nLoadCredential=cert.pem:{keys}/cert.pem\nLoadCredential=key.pem:{keys}/key.pem\n")
        run("systemctl", "daemon-reload")
        at = "/run/credentials/wwg-ctl.service"
        run(WWG, "ctl", "init", "--host", "127.0.0.1", "--tls", "8444", "--cert", f"{at}/cert.pem", "--key", f"{at}/key.pem")
        run("systemctl", "start", "wwg-ctl")
        shown = run("openssl", "s_client", "-connect", "127.0.0.1:8444", "-servername", "vpn.example.test", ok=False, stdin=subprocess.DEVNULL).stdout
        assert "CN = vpn.example.test" in shown or "CN=vpn.example.test" in shown, shown
    finally:
        run("systemctl", "stop", "wwg-ctl")
        shutil.rmtree(drop)
        run("systemctl", "daemon-reload")
        shutil.rmtree((LIB / "wwg-ctl").resolve(), ignore_errors=True)
        (LIB / "wwg-ctl").unlink(missing_ok=True)
        shutil.move(kept, LIB / "wwg-ctl")
        run("chown", "-R", "root:root", LIB / "wwg-ctl")
    run("systemctl", "start", "wwg-ctl")


if __name__ == "__main__":
    sys.exit(main())
