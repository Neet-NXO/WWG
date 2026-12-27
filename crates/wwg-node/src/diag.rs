//! 诊断资料：把本机的状态、设置、日志和系统网络的情况打成一个 zip，供排查问题。
//! 里面没有密钥和加入码。要隐去地址和名称时，打包之前就换掉，收到的人见不到原来的。
mod mask;
mod zip;

use mask::Mask;
use serde_json::Value;
use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::mpsc::channel;
use std::time::Duration;
use wwg_control::bundle::{Hide, MAX_BUNDLE};

/// 一项文字最多留这么多字节，日志留末尾的，别的留开头的。
const LONG: usize = 4 << 20;
/// 一条命令最多等这么久。
const PATIENCE: Duration = Duration::from_secs(10);

/// 从事件循环里取来的部分，其余的在打包的线程里收集。
pub struct Facts {
    /// 文件名和内容。
    pub parts: Vec<(&'static str, Value)>,
    /// 每行一个：记录期间各条线路的变化。
    pub links: Vec<Value>,
    /// 记录期间的详细过程；没有要求先记录时为空。
    pub trace: Option<String>,
    /// 网络的域名后缀，和各台设备的名称。
    pub domain: String,
    pub names: Vec<String>,
}

pub fn pack(mut f: Facts, lines: u32, hide: Hide) -> Result<Vec<u8>, String> {
    f.names.push(crate::files::host_name());
    let mut m = Mask::new(hide, &f.domain, f.names);
    let mut z = zip::Zip::new();
    z.add("README.txt", about(hide, f.trace.is_some()).as_bytes());
    for (name, mut v) in f.parts {
        m.json(&mut v);
        z.add(name, format!("{v:#}\n").as_bytes());
    }
    let links = f.links.into_iter().map(|mut v| {
        m.json(&mut v);
        format!("{v}\n")
    });
    z.add("links.jsonl", links.collect::<String>().as_bytes());
    z.add("system.txt", m.text(&system()).as_bytes());
    z.add("wwg.log", m.text(tail(&journal(lines).unwrap_or_else(crate::logs::last))).as_bytes());
    if let Some(t) = f.trace {
        z.add("trace.log", m.text(tail(&t)).as_bytes());
    }
    let all = z.finish();
    if all.len() > MAX_BUNDLE { Err("诊断资料太大".into()) } else { Ok(all) }
}
fn about(hide: Hide, trace: bool) -> String {
    let hidden = match hide {
        Hide::Nothing => "没有隐去地址和名称",
        Hide::Public => "公网地址和网络以外的域名换成了代号，内网地址和设备名称是原来的",
        Hide::All => "地址、域名、网卡地址和设备名称都换成了代号",
    };
    let trace = if trace { "trace.log     记录期间找路、换路的详细过程\n" } else { "" };
    format!(
        "WWG {} 的诊断资料，收集于 {}。{hidden}；同一个总是换成同一个。\n里面没有密钥和加入码。\n\n\
         status.json   当前状态，与 wwg status --json 相同\n\
         prefs.json    本机的设置\n\
         view.json     控制台给本机的策略、内网、域名\n\
         links.jsonl   各条线路的计数，每 5 秒一行；没有要求先记录时只有一行\n\
         system.txt    系统的地址、路由、防火墙规则、域名服务器，以及本程序占用的资源\n\
         wwg.log       本程序的日志\n{trace}",
        env!("CARGO_PKG_VERSION"),
        crate::logs::stamp(),
    )
}
fn tail(s: &str) -> &str {
    let mut n = s.len().saturating_sub(LONG);
    while !s.is_char_boundary(n) {
        n += 1;
    }
    &s[n..]
}

/// 运行一条命令，取它的输出。
fn run(name: &str, args: &[&str]) -> Result<String, String> {
    let mut c = Command::new(name);
    c.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
    let mut c = c.spawn().map_err(|e| if e.kind() == std::io::ErrorKind::NotFound { "没有这个程序".into() } else { e.to_string() })?;
    let mut from = c.stdout.take().expect("要求了管道").take(LONG as u64);
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        let mut out = vec![];
        let _ = from.read_to_end(&mut out);
        let _ = tx.send(out);
    });
    let out = rx.recv_timeout(PATIENCE);
    // 已经结束的不受影响；没有结束的，是太久了或者输出太多。
    let _ = c.kill();
    let _ = c.wait();
    out.map(|o| String::from_utf8_lossy(&o).into_owned()).map_err(|_| "太久没有结束".into())
}

/// 逐条运行命令，把输出接在一起。
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn outputs(list: &[&str]) -> Vec<(String, Result<String, String>)> {
    let one = |line: &&str| {
        let words: Vec<&str> = line.split(' ').collect();
        (line.to_string(), run(words[0], &words[1..]))
    };
    list.iter().map(one).collect()
}
#[cfg(target_os = "macos")]
fn system() -> String {
    const RUN: [&str; 11] = [
        "sw_vers",
        "uname -a",
        "uptime",
        "ifconfig",
        "netstat -rn",
        "netstat -ibn",
        "scutil --dns",
        "scutil --proxy",
        "sysctl net.inet.ip.forwarding net.inet6.ip6.forwarding net.inet.ip.scopedroute",
        "pfctl -s all",
        "pfctl -a com.apple/* -s rules",
    ];
    let me = std::process::id();
    let own = format!("ps -o pid,rss,vsz,time,%cpu,command -p {me}");
    let runs = outputs(&RUN).into_iter().chain(outputs(&[&own]));
    runs.map(|(what, r)| format!("## {what}\n{}\n\n", r.unwrap_or_else(|e| format!("（{e}）")).trim_end())).collect()
}
#[cfg(target_os = "linux")]
fn system() -> String {
    const FILES: [&str; 6] = ["/etc/os-release", "/proc/version", "/proc/uptime", "/proc/loadavg", "/etc/resolv.conf", "/proc/self/status"];
    const RUN: [&str; 9] = [
        "ip -d address",
        "ip -s link",
        "ip rule",
        "ip -6 rule",
        "ip route show table all",
        "ip -6 route show table all",
        "resolvectl --no-pager status",
        "nft list ruleset",
        "iptables-save",
    ];
    let files = FILES.map(|f| (format!("cat {f}"), std::fs::read_to_string(f).map_err(|e| e.to_string())));
    let open = ("打开的文件和套接字".into(), std::fs::read_dir("/proc/self/fd").map(|d| d.count().to_string()).map_err(|e| e.to_string()));
    let runs = outputs(&RUN);
    files.into_iter().chain([open]).chain(runs).map(|(what, r)| format!("## {what}\n{}\n\n", r.unwrap_or_else(|e| format!("（{e}）")).trim_end())).collect()
}
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn system() -> String {
    format!("{} {}\n", std::env::consts::OS, std::env::consts::ARCH)
}

/// 由 launchd 运行时，日志在文件里，含上次启动以前的。
#[cfg(target_os = "macos")]
fn journal(lines: u32) -> Option<String> {
    let file = crate::service::mac::log("wwg");
    let daemon = std::env::var_os("XPC_SERVICE_NAME").is_some_and(|n| n.to_string_lossy().starts_with("io.github.neet-nxo.wwg"));
    let text = std::fs::read_to_string(file).ok().filter(|_| daemon)?;
    let all: Vec<&str> = text.lines().collect();
    Some(all[all.len().saturating_sub(lines as usize)..].join("\n") + "\n")
}
/// 由 systemd 运行时，日志在它那里，含上次启动以前的。
#[cfg(not(target_os = "macos"))]
fn journal(lines: u32) -> Option<String> {
    std::env::var_os("JOURNAL_STREAM")?;
    let group = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    let unit = group.trim().rsplit('/').next().filter(|u| u.ends_with(".service"))?;
    run("journalctl", &["-u", unit, "-n", &lines.to_string(), "-o", "short-iso-precise", "--utc", "--no-pager", "-q"]).ok().filter(|s| !s.trim().is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn packs_what_it_finds() {
        crate::logs::log("连不上 93.184.215.14");
        let f = |trace| Facts {
            parts: vec![("status.json", json!({ "public": "93.184.215.14:5" }))],
            links: vec![json!({ "at": "now" })],
            trace,
            domain: String::new(),
            names: vec![],
        };
        let (dir, all) =
            (std::env::temp_dir().join(format!("wwg-diag-{}", std::process::id())), pack(f(Some("经 93.184.215.14".into())), 100, Hide::Public).unwrap());
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("x.zip"), &all).unwrap();
        let code = "import sys,zipfile; z=zipfile.ZipFile(sys.argv[1]); print(*z.namelist()); [print(z.read(n).decode()) for n in z.namelist()]";
        if let Ok(o) = Command::new("python3").args(["-c", code]).arg(dir.join("x.zip")).output() {
            let text = String::from_utf8_lossy(&o.stdout);
            assert!(text.starts_with("README.txt status.json links.jsonl system.txt wwg.log trace.log\n"), "{text}");
            assert!(text.contains("\"198.18.0.1:5\"") && text.contains("经 198.18.0.1\n") && !text.contains("93.184"), "{text}");
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[cfg(unix)]
    #[test]
    fn commands_do_not_hang() {
        assert_eq!(run("echo", &["a", "b"]).unwrap(), "a b\n");
        assert_eq!(run("no-such-program", &[]).unwrap_err(), "没有这个程序");
        // 输出太多的，取够了就停下。
        assert_eq!(run("yes", &[]).unwrap().len(), LONG);
        assert_eq!(tail(&"长".repeat(LONG)).len(), LONG / 3 * 3);
    }
}
