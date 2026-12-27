#!/usr/bin/env python3
"""检查测速脚本本身：交替运行、出错的不丢也不当成 0、统计量算得对。运行：python3 tests/bench/test_bench.py"""
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bench
from lab import Lab

# 假隧道：用模拟器在两个命名空间之间建一对 wg0。选项 how 决定怎样出错。
FAKE = """#!%s
import json, subprocess, sys, time
a = dict(zip(sys.argv[2::2], sys.argv[3::2]))
how, ns = a["--set"][4:], a["--netns"]
if how == "exit": sys.exit("坏了")
if a["--side"] == "0":
    subprocess.Popen(["%s", "--a", ns, "--b", ns[:-1] + "b", "--if", "wg0"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
n = 0
while True:
    n += 1000
    with open(a["--stats"], "a") as f:
        if how == "garbage": print("{", file=f)
        if how == "ok": print(json.dumps(dict(src=n, repair=n // 10, rtx=0, drop=0, arq=n // 100, gone=0, paths=1, srtt_ms=1, min_rtt_ms=1)), file=f)
    time.sleep(0.1)
"""


class Bench(unittest.TestCase):
    def run_bench(self, *args):
        cmd = [sys.executable, bench.__file__, "tun", "--rate", "100", "--rtt", "10", "--loss", "0", "--cc", "cubic", *args]
        return subprocess.run([str(x) for x in cmd], capture_output=True, text=True)

    def test_subjects_alternate(self):
        with tempfile.TemporaryDirectory() as dir:
            (Path(dir) / "wwg").touch()
            r = self.run_bench("--cc", "cubic,bbr", "-n", 2, "-s", "bare", "-s", f"wwg@{dir}", "--list")
        got = [(x.split()[-3], x.split()[-2].partition("@")[0], x.split()[-1]) for x in r.stdout.splitlines()]
        self.assertEqual(got, [(c, s, n) for n in "12" for c in ("cubic", "bbr") for s in ("bare", "wwg")])

    def test_failures_are_kept(self):
        """每种出错都记为失败，不影响后面的项。"""
        with tempfile.TemporaryDirectory() as dir:
            exe, out = Path(dir) / "wwg", Path(dir) / "out.jsonl"
            exe.write_text(FAKE % (sys.executable, bench.lab.BIN / "wwg-link"))
            exe.chmod(0o755)
            hows = ("exit", "garbage", "silent", "ok")
            r = self.run_bench("--warm", 1, "--gap", 0, "--omit", 0, "--time", 1, "--out", out, *(x for h in hows for x in ("-s", f"wwg@{dir} how={h}")))
            v = [json.loads(x) for x in open(out)]
        self.assertEqual([x["subject"].split("=")[1] for x in v], list(hows), r.stderr)
        self.assertEqual(["mbps" in x for x in v], [False, False, False, True], v)
        for x, why in zip(v, ("坏了", "JSONDecodeError", "没有写出统计")):
            self.assertIn(why, x["error"])
        self.assertGreater(v[3]["mbps"], 50)
        self.assertAlmostEqual(v[3]["loss_fec"], 0.01, delta=0.001)
        self.assertEqual((r.returncode, r.stdout.count("1 次失败")), (1, 3))

    def test_table_leaves_failures_out_of_the_mean(self):
        good = dict(scene="tun", name="x", subject="wwg", mbps=100, probe=dict(p50=1, p99=2, lost=0), loss_link=0, cpu=[1, 1], rss_mb=[1, 1], sim_late_ms=0)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            bench.table([good, dict(scene="tun", name="x", subject="wwg", error="坏了"), {**good, "mbps": 200, "sim_missed": 7}])
        self.assertIn("150（100–200）", out.getvalue())
        self.assertIn("1 次失败", out.getvalue())
        self.assertIn("漏收 7 个包", out.getvalue())

    def test_small_traffic(self):
        with Lab() as l:
            a, b, (link,) = l.pair(dict(delay=5))
            with contextlib.closing(bench.Probe(a, b, b.ip4[0])) as p, contextlib.closing(bench.Short(a, b, b.ip4[0])) as s:
                start = time.time()
                time.sleep(0.5)
                link.down()  # 断开之后不再恢复，也要算进最长中断
                time.sleep(1)
                r = p.result(start, time.time())
                link.up()
                self.assertAlmostEqual(r["gap_ms"], 1000, delta=150)
                self.assertGreater(r["lost"], 50)
                self.assertAlmostEqual(r["min"], 10, delta=1)
                b.nft(f"table inet {l.id} {{ chain in {{ type filter hook input priority 0; tcp dport {s.PORT} reject with tcp reset; }}; }}")
                time.sleep(1)
                r = s.result()
                self.assertGreater(min(r["n"], r["failed"]), 0)


if __name__ == "__main__":
    unittest.main()
