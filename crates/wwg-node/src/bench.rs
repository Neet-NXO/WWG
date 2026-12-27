//! 测速用的一端：固定的密钥和对端，不需要控制器。由 `tests/bench/bench.py` 启动。
//!
//! ```text
//! wwg bench-node --netns 名称 --local A[,A2] --peer B[,B2] --side 0|1 --tun wg0 --stats 文件 [--paths N] [--set 键=值 …]
//! ```
use crate::core::Core;
use crate::table::Via;
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use wwg_base::{Prefix, now};
use wwg_carrier::NetOpts;
use wwg_control::Lpm;
use wwg_crypto::{Cipher, Identity, Key, NetworkId};
use wwg_link::Tuning;
use wwg_tun::{Config, Mode, Tun};

const PORT: u16 = 5000;

pub fn bench(args: &[String]) -> Result<(), String> {
    let (mut local, mut peer): (Vec<IpAddr>, Vec<IpAddr>) = (vec![], vec![]);
    let (mut side, mut tun, mut stats) = (0u8, "wg0".to_string(), None);
    let mut tuning = Tuning { max_paths: 1, ..Default::default() };
    let mut cipher = Cipher::best();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut v = || it.next().ok_or_else(|| format!("{a} 后面缺少参数"));
        let list = |s: &str| s.split(',').map(|x| x.parse().map_err(|_| format!("地址不对：{x}"))).collect::<Result<Vec<IpAddr>, _>>();
        match a.as_str() {
            "--netns" => enter(v()?)?,
            "--local" => local = list(v()?)?,
            "--peer" => peer = list(v()?)?,
            "--side" => side = v()?.parse().map_err(|_| "--side 只能是 0 或 1")?,
            "--tun" => tun = v()?.clone(),
            "--stats" => stats = Some(v()?.clone()),
            "--paths" => tuning.max_paths = v()?.parse().map_err(|_| "--paths 应为整数")?,
            "--set" => {
                let s = v()?;
                let (k, x) = s.split_once('=').ok_or_else(|| format!("应写成 键=值：{s}"))?;
                let x: f64 = x.parse().map_err(|_| format!("{k} 的值不是数字"))?;
                match k {
                    "chacha" => cipher = if x > 0.0 { Cipher::ChaCha } else { Cipher::Aes },
                    _ if tuning.set(k, x) => {}
                    _ => return Err(format!("没有这个参数：{k}")),
                }
            }
            _ => return Err(format!("不认识的参数：{a}")),
        }
    }
    if local.is_empty() || local.len() != peer.len() {
        return Err("--local 和 --peer 的个数要相同，且不能为空".into());
    }
    tuning.max_paths = tuning.max_paths.max(local.len());
    let who = |s: u8| Identity::from_seed(&[s + 1; Identity::SEED]);
    let (me, other) = (who(side), who(1 - side));
    let io = |e: std::io::Error| e.to_string();
    let mut core = Core::new(Arc::new(me), NetworkId([7; 16]), cipher, NetOpts::default(), tuning).map_err(io)?;
    core.nat.kind = wwg_proto::nat::Kind::Open;
    core.set_keys(vec![Key([9; 32])], vec![]);
    let mode = Mode::Tun;
    core.set_tun(Tun::open(&Config { name: tun, mode, mtu: 1420, mac: [2, 0, 0, 0, 0, side + 1] }).map_err(io)?, false).map_err(io)?;
    let p = core.t.insert(other.id(), "peer", cipher);
    core.access.open = true;
    core.t.get_mut(p).ok_or("登记失败")?.kem = Some(Box::new(*other.kem_public()));
    let all: Vec<(Prefix, u32)> = ["0.0.0.0/0", "::/0"].iter().map(|x| (x.parse().expect("常量"), p)).collect();
    core.lpm = Lpm::new(all);
    let mut vias = vec![];
    for (i, (a, b)) in local.iter().zip(&peer).enumerate() {
        let s = core.open_udp(SocketAddr::new(*a, PORT)).map_err(io)?;
        if i == 0 {
            core.main[a.is_ipv6() as usize] = Some(s);
        }
        vias.push(Via::direct(s, SocketAddr::new(*b, PORT)));
    }
    let start = now();
    core.t.get_mut(p).ok_or("登记失败")?.ends = vec![wwg_control::Endpoint { carrier: wwg_control::Carrier::Udp, addr: vias[0].to }];
    if side == 0 {
        core.t.get_mut(p).ok_or("登记失败")?.keep = true;
        core.touch(p);
    }
    let mut next = start;
    loop {
        core.turn(next);
        while let Some(n) = core.notes.pop_front() {
            if let crate::core::Note::Up { peer, .. } = n {
                // 其余各条链路的地址由双方各自验证。
                for v in &vias[1..] {
                    core.meet(now(), peer, *v);
                }
            }
        }
        let t = now();
        if t >= next {
            next = t + 0.5;
            if let (Some(f), Some(c)) = (&stats, core.t.get(p).and_then(|x| x.chan.as_ref())) {
                let s = c.link.stats();
                let line = serde_json::json!({
                    "t": t - start, "src": s.sent_source, "repair": s.sent_repair, "rtx": s.sent_rtx, "drop": s.dropped,
                    "arq": s.refetched, "gone": s.gone, "paths": s.active, "ready": s.ready, "want": s.want,
                    "srtt_ms": s.srtt * 1e3, "min_rtt_ms": s.min_rtt * 1e3, "expected": s.expected, "missed": s.missed, "fixed": s.fixed,
                    "mbps": s.capacity * 8e-6, "fec": s.fec, "rho": s.rho, "window": s.window, "queued": s.queued, "fail": s.failovers,
                    "busy": core.busy, "inner": c.link.mtu(), "tx": [core.net.tx.stats.calls, core.net.tx.stats.full, core.net.tx.stats.other],
                });
                let f = std::fs::OpenOptions::new().append(true).create(true).open(f);
                let _ = f.and_then(|mut f| writeln!(f, "{line}"));
            }
        }
    }
}

/// 进入一个网络命名空间。
#[cfg(target_os = "linux")]
fn enter(name: &str) -> Result<(), String> {
    use std::os::fd::AsRawFd;
    let f = std::fs::File::open(format!("/run/netns/{name}")).map_err(|e| format!("打不开命名空间 {name}：{e}"))?;
    // 安全性：fd 在调用期间有效；此时只有一个线程。
    if unsafe { libc::setns(f.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
        return Err(format!("进入命名空间 {name} 失败：{}", std::io::Error::last_os_error()));
    }
    Ok(())
}
#[cfg(not(target_os = "linux"))]
fn enter(_: &str) -> Result<(), String> {
    Err("只有 Linux 有网络命名空间".into())
}
