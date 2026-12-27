//! 跨重启要记住的几样东西：本机和各对端用过的最大时间戳，控制器的公钥，用上了的地址池。
//!
//! 时间戳只增不减，路径上的人录下的旧握手才得不到应答；本机的时钟往回调过，对端也不会因此不认识它。
use crate::core::Core;
use crate::files::Dir;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io;
use std::net::Ipv4Addr;
use wwg_base::{Prefix, unix_ms};
use wwg_crypto::{NodeId, kem};

const FILE: &str = "memo.json";
/// 存盘的时间戳比用过的多出这么多毫秒，这段时间内就不必再写。
const MARGIN: u64 = 15 * 60_000;
/// 对端的时间戳变了，最多隔这么多秒写一次。
const EVERY: f64 = 600.0;
/// 没有记录的节点，时间戳最多比本机启动时早这么多毫秒。时钟更不准的新设备会得不到应答。
const SLACK: u64 = 86_400_000;

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct Saved {
    clock: u64,
    times: HashMap<String, u64>,
    /// 控制器的编号和 KEM 公钥，十六进制。
    control: Option<(String, String)>,
    pool: Option<Prefix>,
}

pub struct Memo {
    /// 已存盘的本机时间戳上限。
    clock: u64,
    /// 已存盘的各对端时间戳之和，用来判断有没有变化。
    sum: u64,
    at: f64,
    control: Option<(NodeId, Box<kem::Public>)>,
    pool: Option<Prefix>,
    /// 写不进去时隔一阵再试，只报告一次。
    failed: bool,
}

impl Memo {
    /// 读出来交给核心。文件损坏时当作没有：后果只是多一次索取公钥，不值得因此不启动。
    pub fn load(dir: &Dir, core: &mut Core) -> io::Result<Memo> {
        let s: Saved = dir.text(FILE)?.and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
        core.hs.set_clock(s.clock);
        core.t.floor = unix_ms().saturating_sub(SLACK);
        core.t.times = s.times.iter().filter_map(|(k, v)| Some((k.parse().ok()?, *v))).collect();
        let control = s.control.and_then(|(id, k)| Some((id.parse().ok()?, Box::new(unhex(&k)?.try_into().ok()?))));
        Ok(Memo { clock: s.clock, sum: 0, at: 0.0, control, pool: s.pool, failed: false })
    }
    /// 上次核对过的控制器公钥。知道它就不必索取，也不给别人冒充的机会。
    pub fn control(&self, id: &NodeId) -> Option<Box<kem::Public>> {
        self.control.as_ref().filter(|c| c.0 == *id).map(|c| c.1.clone())
    }
    pub fn set_control(&mut self, id: NodeId, kem: Box<kem::Public>) {
        if self.control(&id).as_ref() != Some(&kem) {
            self.control = Some((id, kem));
            self.clock = 0; // 立即存盘
        }
    }
    /// 能不能把地址池装进路由表。near 是本机直连的网段。
    ///
    /// 第一次见到时就与它们重叠的不能装：控制器可以凭它截走用户局域网里的流量，例如发往路由器上的 DNS。
    /// 用上之后才出现的重叠，以地址池为准：否则陌生网络只要把网段设成一样，就能截走本该进隧道的流量。
    pub fn accepts(&mut self, pool: Prefix, near: &[Prefix]) -> bool {
        if self.pool != Some(pool) {
            // 运营商级 NAT 的地址段不会是局域网，别的组网程序和蜂窝网卡倒常用它。
            let shared = Prefix::new(Ipv4Addr::new(100, 64, 0, 0).into(), 10);
            let lan = |n: &&Prefix| **n != Prefix::host(n.addr) && !shared.covers(n);
            if near.iter().filter(lan).any(|n| n.overlaps(&pool)) {
                return false;
            }
            self.pool = Some(pool);
            self.clock = 0; // 立即存盘
        }
        true
    }
    pub fn forget_pool(&mut self) {
        self.pool = None;
    }
    /// 每轮调用一次，绝大多数时候只做两次比较。
    pub fn poll(&mut self, t: f64, dir: &Dir, core: &Core) {
        if core.hs.clock() > self.clock && t >= self.at || t >= self.at + EVERY && sum(core) != self.sum {
            self.write(t, dir, core, MARGIN);
        }
    }
    /// 正常退出时把准确的值写下来。
    pub fn finish(&mut self, dir: &Dir, core: &Core) {
        self.write(0.0, dir, core, 0);
    }
    fn write(&mut self, t: f64, dir: &Dir, core: &Core, margin: u64) {
        let clock = core.hs.clock() + margin;
        // 一天以前的，下次启动时已经由 SLACK 管着。
        let old = unix_ms().saturating_sub(SLACK);
        let live = core.t.iter().filter(|x| x.1.kem_hash.is_some() || x.1.keep).map(|x| (x.1.id, x.1.last_time));
        let times = core.t.times.iter().map(|x| (*x.0, *x.1)).chain(live).filter(|x| x.1 > old).map(|x| (x.0.to_string(), x.1)).collect();
        let control = self.control.as_ref().map(|(id, k)| (id.to_string(), hex(&k[..])));
        let data = serde_json::to_vec(&Saved { clock, times, control, pool: self.pool }).expect("总能写成 JSON");
        match dir.write(FILE, &data) {
            Ok(()) => (self.clock, self.sum, self.at, self.failed) = (clock, sum(core), t, false),
            Err(e) => {
                if !std::mem::replace(&mut self.failed, true) {
                    crate::logs::log(&format!("写 {FILE} 失败：{e}"));
                }
                self.at = t + 60.0;
            }
        }
    }
}
fn sum(core: &Core) -> u64 {
    core.t.iter().filter(|x| x.1.kem_hash.is_some() || x.1.keep).fold(0, |a, x| a.wrapping_add(x.1.last_time))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn unhex(s: &str) -> Option<Vec<u8>> {
    s.as_bytes().chunks(2).map(|c| u8::from_str_radix(std::str::from_utf8(c).ok()?, 16).ok()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pool_over_the_lan_is_not_used() {
        let p = |s: &str| s.parse::<Prefix>().unwrap();
        let mut m = Memo { clock: 9, sum: 0, at: 0.0, control: None, pool: None, failed: false };
        let near = [p("192.168.1.0/24"), p("100.64.3.0/24"), p("10.9.9.9/32")];
        for bad in ["192.168.1.0/30", "192.168.1.0/24", "192.168.0.0/16"] {
            assert!(!m.accepts(p(bad), &near) && m.clock == 9);
        }
        // 不与局域网重叠的用上了，之后换到同一段地址的网络里，仍然有效。
        for good in ["100.64.0.0/10", "10.0.0.0/8"] {
            assert!(m.accepts(p(good), &near) && std::mem::replace(&mut m.clock, 9) == 0);
            assert!(m.accepts(p(good), &[p(good)]) && m.clock == 9);
        }
        m.forget_pool();
        assert!(!m.accepts(p("10.0.0.0/8"), &[p("10.0.0.0/8")]));
    }
}
