#!/usr/bin/env python3
"""在真实的 systemd 里检查安装脚本：安装、组网、升级、换回旧版、备份恢复、卸载。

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
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BIN, UNITS, LIB = Path("/usr/local/bin"), Path("/etc/systemd/system"), Path("/var/lib")
ALL = ["wwg", "wwg-ctl", "wwg-relay"]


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


def status(prog="wwg"):
    r = run(BIN / prog, "status", "--json", ok=False)
    return json.loads(r.stdout) if r.returncode == 0 else {}


def members():
    """控制器看到的成员：名称 → 是否在线。"""
    return {m["member"]["name"]: m["member"].get("online", False) for m in json.loads(run(BIN / "wwg-ctl", "members", "--json").stdout)["members"]}


def tun():
    """虚拟网卡已经建好，而且带着网络分配的地址。"""
    r = run("ip", "-o", "addr", "show", "dev", "wwg0", ok=False)
    return r.returncode == 0 and any(a in r.stdout for a in (status().get("me") or {}).get("addrs", []))


def online(prog="wwg"):
    """已加入，而且和控制器有会话。"""
    v = status(prog)
    return v.get("joined") and (v.get("control") or {}).get("link")


class Files:
    """一套安装文件，可以改动其中的程序。"""

    def __init__(self, src, tmp, name):
        self.dir = Path(tmp) / name
        shutil.copytree(src, self.dir)

    def change(self, libc, prog, text):
        """把一个包里的某个程序换成脚本，并更新校验和。"""
        name = f"wwg-linux-{platform.machine()}-{libc}"
        with tempfile.TemporaryDirectory() as d:
            run("tar", "-xzf", self.dir / f"{name}.tar.gz", "-C", d)
            p = Path(d) / name / prog
            p.write_text(text)
            p.chmod(0o755)
            with tarfile.open(self.dir / f"{name}.tar.gz", "w:gz") as t:
                t.add(Path(d) / name, name)
        self.sum()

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

        step("安装三个程序")
        print(install(*ALL))
        assert active("wwg") and active("wwg-relay")
        for n in ALL:
            assert prop(n, "UnitFileState") == "enabled", n
        time.sleep(2.5)
        assert not active("wwg-ctl") and prop("wwg-ctl", "NRestarts") == "0", "还没有建立网络，不应反复启动"

        step("建立网络，成员和中继加入")
        run(BIN / "wwg-ctl", "init", "--host", "127.0.0.1", "--tls", "8443")
        run("systemctl", "start", "wwg-ctl")
        # 服务会报告就绪，所以启动命令返回后不必再等。
        run(BIN / "wwg-ctl", "settings")
        pid = prop("wwg-ctl", "MainPID")
        uid = Path(f"/proc/{pid}").stat().st_uid
        assert uid != 0, "控制器不应以管理员身份运行"
        code = run(BIN / "wwg-ctl", "code", "--auto").stdout.strip()
        print(run(BIN / "wwg", "join", "--name", "one", input=code).stdout.strip())
        print(run(BIN / "wwg-relay", "join", "--name", "two", input=code).stdout.strip())
        run(BIN / "wwg-ctl", "relay", "approve", "two")
        until("成员在线", online)
        until("虚拟网卡建好", tun)
        until("中继在线", lambda: online("wwg-relay"))
        ids = status()["id"], status("wwg-relay")["id"]
        assert not status().get("warnings"), status()["warnings"]
        with urllib.request.urlopen("http://127.0.0.1:9180/", timeout=10) as r:
            assert 'type="module"' in r.read().decode(), "安装包里没有编进网页控制台"

        step("升级：不写程序名，服务重新启动，身份不变；停着的服务保持停止")
        run("systemctl", "stop", "wwg-relay")
        before = prop("wwg", "MainPID")
        print(install())
        assert prop("wwg", "MainPID") != before and not active("wwg-relay")
        run("systemctl", "start", "wwg-relay")
        until("成员恢复", online)
        until("中继恢复", lambda: online("wwg-relay"))
        assert ids == (status()["id"], status("wwg-relay")["id"])
        clean_stage()

        step("新版本启动不了：换回原来的版本，返回 1")
        broken = Files(src, tmp, "broken")
        for libc in ("gnu", "musl"):
            broken.change(libc, "wwg", '#!/bin/sh\n[ "$1" = help ]\n')
        old = (BIN / "wwg").read_bytes()
        r = run("sh", script, "--from", broken.dir, "wwg", ok=False)
        print(r.stdout)
        assert r.returncode == 1 and "已换回" in r.stdout and (BIN / "wwg").read_bytes() == old
        until("成员恢复", online)
        clean_stage()

        step("从网址下载；glibc 版运行不了时改用 musl 版")
        old_os = Files(src, tmp, "old-os")
        old_os.change("gnu", "wwg", "#!/bin/sh\nexit 1\n")
        with web(old_os.dir) as url:
            print(run("sh", "-s", "--", "--from", url, "wwg", input=script.read_text()).stdout)
        with tarfile.open(src / f"wwg-linux-{platform.machine()}-musl.tar.gz") as t:
            musl = t.extractfile(f"wwg-linux-{platform.machine()}-musl/wwg").read()
        assert (BIN / "wwg").read_bytes() == musl
        until("成员恢复", online)

        step("换文件之后登录断开：脚本仍会做完")
        before = prop("wwg", "MainPID")
        p = subprocess.Popen(["sh", str(script), "wwg"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True)
        until("开始换文件", lambda: list(BIN.glob(".wwg-install.*/old-wwg")) or p.poll() is not None)
        p.stdout.close()
        with contextlib.suppress(ProcessLookupError):
            os.killpg(p.pid, signal.SIGHUP)
        assert p.wait(60) == 0 and prop("wwg", "MainPID") not in (before, "0")
        until("成员恢复", online)
        clean_stage()

        step("备份控制器，卸载后从备份恢复")
        backup = Path(tmp) / "backup.tar.gz"
        run("tar", "-czhf", backup, "--owner=0", "--group=0", "-C", LIB, "wwg-ctl")
        print(install("--uninstall", "wwg-ctl"))
        assert not (BIN / "wwg-ctl").exists() and (LIB / "wwg-ctl/site.json").exists()
        shutil.rmtree((LIB / "wwg-ctl").resolve())
        (LIB / "wwg-ctl").unlink(missing_ok=True)
        install("wwg-ctl")
        run("tar", "-xzf", backup, "-C", LIB)
        run("systemctl", "start", "wwg-ctl")
        assert set(members()) == {"one", "two"}, members()
        until("成员重新连上控制器", lambda: all(members().values()), 60)

        step("由 systemd 转交只有管理员能读的证书")
        # Docker 容器里的 systemd 往往做不到，与 WWG 无关；自动构建用的是真的机器，不能跳过。
        probe = run("systemd-run", "-q", "--wait", "--pipe", "-p", "DynamicUser=yes", "-p", f"LoadCredential=k:{script}",
                    "sh", "-c", 'cat "$CREDENTIALS_DIRECTORY/k"', ok=False)
        if probe.returncode == 0 or os.environ.get("CI"):
            certificate(tmp)
        else:
            print(f"跳过：本机的 systemd 不能转交文件（{probe.stdout.strip()}）")

        step("卸载：还原网络，保留身份")
        print(install("--uninstall"))
        for n in ALL:
            assert not (BIN / n).exists() and not (UNITS / f"{n}.service").exists() and (LIB / n).exists(), n
        assert not Path("/sys/class/net/wwg0").exists(), "网卡还在"

        step("重新安装后仍是原来的成员，然后连身份一起删除")
        install("wwg", "wwg-relay")
        assert ids == (status()["id"], status("wwg-relay")["id"])
        print(install("--purge", *ALL))
        assert not (LIB / "wwg").exists() and not (LIB / "wwg-relay").exists()
        assert not (LIB / "private/wwg-relay").exists() and (LIB / "wwg-ctl/site.json").exists(), "控制器的私钥不该自动删除"
        clean_stage()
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
        shutil.rmtree(tmp, ignore_errors=True)
    return 0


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
        run(BIN / "wwg-ctl", "init", "--host", "127.0.0.1", "--tls", "8444", "--cert", f"{at}/cert.pem", "--key", f"{at}/key.pem")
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
