//! 命令行和运行中的命令。
use crate::engine::Engine;
use crate::shape::Shape;
use crate::sys;
use serde_json::{Value, json};
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsFd, AsRawFd};

const HELP: &str = "\
用法：wwg-link --a 命名空间 --b 命名空间 [选项]
      wwg-flowlink --a 命名空间 --b 命名空间 [选项]

在两个命名空间里各建一个 TUN 网卡，互相转发 IPv4 和 IPv6 包。地址、MTU（不超过 2000）和启用由调用者设置。

  --if 名称      网卡名，默认 lk0，两边相同
  --rate 1000    总限速，Mbps；0 为不限（默认）
  --flow 50      每条流的限速，Mbps；0 为不限（默认）。只有 wwg-flowlink 有
  --delay 25     单向时延，毫秒；默认 0
  --buf 1.0      队列长度，为“限速 × 两个方向时延之和”的倍数，至少 64 个包（wwg-flowlink 为 16 个）；默认 1
  --loss 5       丢包率，百分比；默认 0
  --burst 5      平均连丢几个包；默认 1，即各包独立
  --cut 0        1 为断开
  --seed 1       随机种子
  --cpu 0,1      只在这些核心上运行

数值写成“甲,乙”时，甲用于 a 到 b，乙用于反方向。

就绪后在标准输出打印 {\"ready\":true}。之后从标准输入每行读一条命令，每条命令回一行 JSON：
  rate 500 loss 2,0   改参数，名称同上，可以一次改几个
  down / up           断开 / 恢复，等于 cut 1 / cut 0；断开时排队和路上的包一起丢掉
  stats               统计。计数从启动时算起；queue_ms（排队）和 late_ms（模拟器自己晚了多久）只含上次 stats 之后的包；
                      missed 是模拟器来不及取、被网卡丢掉的包，不为 0 时结果不可信
  quit                打印统计后退出，与收到 SIGINT、SIGTERM 相同
标准输入关闭后继续运行。";

/// 命令行给出的参数，单位与命令行相同；每项依次为两个方向的值。
#[derive(Clone, Debug, PartialEq)]
struct Conf {
    per_flow: bool,
    rate: [f64; 2],
    flow: [f64; 2],
    delay: [f64; 2],
    buf: [f64; 2],
    loss: [f64; 2],
    burst: [f64; 2],
    cut: [f64; 2],
}
impl Conf {
    fn new(per_flow: bool) -> Self {
        let z = [0.0; 2];
        Conf { per_flow, rate: z, flow: z, delay: z, buf: [1.0; 2], loss: z, burst: [1.0; 2], cut: z }
    }
    fn set(&mut self, key: &str, value: &str) -> Result<(), String> {
        let (slot, max) = match key {
            "rate" => (&mut self.rate, 1e6),
            "flow" if self.per_flow => (&mut self.flow, 1e6),
            "delay" => (&mut self.delay, 1e4),
            "buf" => (&mut self.buf, 1e4),
            "loss" => (&mut self.loss, 100.0),
            "burst" => (&mut self.burst, 1e6),
            "cut" => (&mut self.cut, 1.0),
            _ => return Err(format!("没有这个参数：{key}")),
        };
        let one = |s: &str| s.parse().ok().filter(|v| (0.0..=max).contains(v)).ok_or(format!("{key} 须为 0 到 {max} 的数"));
        let (a, b) = value.split_once(',').unwrap_or((value, value));
        *slot = [one(a)?, one(b)?];
        Ok(())
    }
    /// 丢包率和突发长度互相牵制，要等参数都给全了再查。连丢之间至少隔一个好包，因此丢包率高而突发短时做不到。
    fn check(&self) -> Result<(), String> {
        let bad = |i: usize| self.burst[i] > 1.0 && self.loss[i] < 100.0 && self.loss[i] / 100.0 > self.burst[i] / (self.burst[i] + 1.0);
        if bad(0) || bad(1) { Err("丢包率太高，平均突发长度须更长".into()) } else { Ok(()) }
    }
    /// 执行一行命令；出错时一项也不改。
    fn command(&mut self, line: &str) -> Result<(), String> {
        let mut next = self.clone();
        let words: Vec<&str> = line.split_ascii_whitespace().collect();
        match words[..] {
            ["down"] => next.set("cut", "1")?,
            ["up"] => next.set("cut", "0")?,
            _ => {
                for w in words.chunks(2) {
                    let [k, v] = w else { return Err(format!("{} 缺少数值", w[0])) };
                    next.set(k, v)?;
                }
            }
        }
        next.check()?;
        *self = next;
        Ok(())
    }
    fn shapes(&self) -> [Shape; 2] {
        let rtt = (self.delay[0] + self.delay[1]) / 1e3;
        let least = if self.per_flow { 16.0 } else { 64.0 } * 1500.0;
        [0, 1].map(|i| {
            let (rate, flow) = (self.rate[i] * 1e6 / 8.0, self.flow[i] * 1e6 / 8.0);
            let buffer = |r: f64| (r * rtt * self.buf[i]).max(least);
            Shape {
                rate,
                flow,
                rate_buf: buffer(rate),
                flow_buf: buffer(flow),
                delay: self.delay[i] / 1e3,
                loss: self.loss[i] / 100.0,
                burst: self.burst[i],
                cut: self.cut[i] >= 0.5,
            }
        })
    }
}

struct Args {
    conf: Conf,
    ns: [String; 2],
    dev: String,
    seed: u64,
    cpus: Vec<usize>,
}
fn parse(per_flow: bool, mut args: impl Iterator<Item = String>) -> Result<Args, String> {
    let mut o = Args { conf: Conf::new(per_flow), ns: Default::default(), dev: "lk0".into(), seed: 1, cpus: vec![] };
    while let Some(k) = args.next() {
        if k == "--help" || k == "-h" {
            println!("{HELP}");
            std::process::exit(0);
        }
        let v = args.next().ok_or(format!("{k} 缺少数值"))?;
        let bad = || format!("{k} 的值不对：{v}");
        match k.as_str() {
            "--a" => o.ns[0] = v,
            "--b" => o.ns[1] = v,
            "--if" => o.dev = v,
            "--seed" => o.seed = v.parse().map_err(|_| bad())?,
            "--cpu" => o.cpus = v.split(',').map(str::parse).collect::<Result<_, _>>().map_err(|_| bad())?,
            _ => o.conf.set(k.strip_prefix("--").unwrap_or(&k), &v)?,
        }
    }
    o.conf.check()?;
    if o.ns.iter().any(String::is_empty) {
        return Err("须用 --a 和 --b 给出两个命名空间；用法见 --help".into());
    }
    Ok(o)
}

/// 从字节流里切出命令。过长的行整行丢弃。
#[derive(Default)]
struct Lines {
    line: Vec<u8>,
    skip: bool,
}
impl Lines {
    fn feed(&mut self, data: &[u8], mut run: impl FnMut(Option<&str>)) {
        for &b in data {
            if b != b'\n' {
                self.skip |= self.line.len() >= 1000;
                if !self.skip {
                    self.line.push(b);
                }
                continue;
            }
            run(std::str::from_utf8(&self.line).ok().filter(|_| !self.skip));
            self.line.clear();
            self.skip = false;
        }
    }
}

fn say(v: &Value) {
    // 读的一方可能已经退出，不必理会。
    let _ = writeln!(std::io::stdout(), "{v}");
}

fn serve(per_flow: bool) -> Result<(), String> {
    let Args { mut conf, ns, dev, seed, cpus } = parse(per_flow, std::env::args().skip(1))?;
    let signal = sys::signals().map_err(|e| format!("无法接管信号：{e}"))?;
    if !cpus.is_empty() {
        sys::pin(&cpus).map_err(|e| format!("无法绑定核心：{e}"))?;
    }
    let open = |ns: &String| {
        sys::enter_netns(ns).map_err(|e| format!("无法进入命名空间 {ns}：{e}"))?;
        let tun = sys::open_tun(&dev).map_err(|e| format!("无法在 {ns} 中打开网卡 {dev}：{e}"))?;
        // 内容属于打开时所在的命名空间，此后可以反复读。
        Ok::<_, String>((tun, File::open("/proc/thread-self/net/dev").map_err(|e| format!("无法读取网卡计数：{e}"))?))
    };
    let [(a, a_count), (b, b_count)] = [open(&ns[0])?, open(&ns[1])?];
    let engine = Engine::start([a, b], conf.shapes(), seed, per_flow).map_err(|e| e.to_string())?;
    let stats = || {
        let mut v = engine.stats();
        for (side, count) in [("ab", &a_count), ("ba", &b_count)] {
            v[side]["missed"] = sys::tx_dropped(count, &dev).into();
        }
        v
    };
    say(&json!({"ready": true}));
    // 不经标准库的缓冲：一次来的命令很多时，留在缓冲里的那些等不到下一次可读。
    let mut input = File::from(std::io::stdin().as_fd().try_clone_to_owned().map_err(|e| e.to_string())?);
    let mut from = input.as_raw_fd();
    let (mut lines, mut buf, mut quit) = (Lines::default(), [0; 4096], false);
    while !quit {
        let [typed, stop] = sys::wait_readable([from, signal.as_raw_fd()]);
        quit = stop;
        if typed && !stop {
            let n = input.read(&mut buf).unwrap_or(0);
            if n == 0 {
                from = -1;
            }
            lines.feed(&buf[..n], |line| match line.map(str::trim) {
                Some("") => {}
                Some("quit") => quit = true,
                Some("stats") => say(&stats()),
                line => say(&match line.ok_or("命令过长或不是文本".into()).and_then(|l| conf.command(l)) {
                    Ok(()) => {
                        engine.set(conf.shapes());
                        json!({"ok": true})
                    }
                    Err(e) => json!({"error": e}),
                }),
            });
        }
    }
    say(&stats());
    Ok(())
}

/// 两个程序的入口。per_flow：按流限速。
pub fn run(per_flow: bool) {
    if let Err(e) = serve(per_flow) {
        eprintln!("{e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn args(per_flow: bool, s: &str) -> Result<Args, String> {
        parse(per_flow, s.split(' ').map(String::from))
    }

    #[test]
    fn options_and_units() {
        let o = args(true, "--a x --b y --rate 1000,100 --delay 25 --buf 0.5 --loss 5 --burst 5 --flow 50 --seed 7 --cpu 0,1").unwrap();
        assert_eq!((o.ns[0].as_str(), o.ns[1].as_str(), o.dev.as_str(), o.seed, &o.cpus[..]), ("x", "y", "lk0", 7, &[0, 1][..]));
        let [a, b] = o.conf.shapes();
        assert_eq!((a.rate, b.rate, a.flow, a.delay), (125e6, 12.5e6, 6.25e6, 0.025));
        assert_eq!((a.rate_buf, b.rate_buf, a.flow_buf), (3.125e6, 312_500.0, 156_250.0));
        assert_eq!((a.loss, a.burst, a.cut), (0.05, 5.0, false));
        // 缓冲有下限
        assert_eq!(args(true, "--a x --b y --rate 1").unwrap().conf.shapes()[0].rate_buf, 24e3);
        assert_eq!(args(false, "--a x --b y --rate 1").unwrap().conf.shapes()[0].rate_buf, 96e3);
        // 两项的先后无关
        assert!(args(false, "--a x --b y --loss 60 --burst 5").is_ok() && args(false, "--a x --b y --burst 5 --loss 60").is_ok());
        for bad in [
            "--a x",
            "--a x --b y --flow 5",
            "--a x --b y --rate",
            "--a x --b y --rate -1",
            "--a x --b y --loss 101",
            "--a x --b y --delay nan",
            "--a x --b y --cpu z",
            "--a x --b y --loss 90 --burst 2",
            "--a x --b y zz 1",
        ] {
            assert!(args(false, bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn commands_apply_whole_or_not_at_all() {
        let mut c = Conf::new(false);
        c.command("rate 500 loss 2,0").unwrap();
        assert_eq!((c.rate, c.loss), ([500.0; 2], [2.0, 0.0]));
        let before = c.clone();
        for bad in ["rate 9 loss x", "rate 9 loss", "rate 9 what 1", "down now", "flow 3", "rate 1,2,3", "loss inf"] {
            assert!(c.command(bad).is_err(), "{bad}");
            assert_eq!(c, before);
        }
        c.command("down").unwrap();
        assert!(c.shapes().iter().all(|s| s.cut));
        c.command("cut 0,1").unwrap();
        assert_eq!(c.shapes().map(|s| s.cut), [false, true]);
        c.command("up").unwrap();
        assert_eq!(c, before);
        // 互相牵制的两项一起改时，中间状态不合理也没有关系。
        c.command("loss 60 burst 2").unwrap();
        c.command("loss 80 burst 5").unwrap();
        c.command("burst 2 loss 60").unwrap();
        assert!(c.command("loss 80").is_err());
    }

    #[test]
    fn lines_survive_garbage() {
        let mut l = Lines::default();
        let mut got = vec![];
        let mut long = vec![b'x'; 100_000];
        long.extend_from_slice(b"\nup\n\xff\xfe\nst");
        l.feed(&long, |s| got.push(s.map(String::from)));
        assert!(l.line.capacity() < 5000);
        l.feed(b"ats\r\n", |s| got.push(s.map(String::from)));
        assert_eq!(got, [None, Some("up".into()), None, Some("stats\r".into())]);
        let mut rng = wwg_base::Rng(3);
        let mut c = Conf::new(true);
        for _ in 0..2000 {
            let junk: Vec<u8> = (0..rng.below(80)).map(|_| b"rate loss burst delay cut up 0123.,-e \n\xff"[rng.below(40) as usize]).collect();
            l.feed(&junk, |s| {
                let _ = s.map(|s| c.command(s));
                assert!(c.shapes().iter().all(|s| s.rate.is_finite() && s.delay >= 0.0 && s.loss <= 1.0 && s.rate_buf >= 24e3));
            });
        }
    }
}
