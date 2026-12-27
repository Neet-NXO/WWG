//! 流量记录：管理员打开以后，记下与每个成员之间有过哪些连接、各有多少流量，见 [`wwg_control::flow`]。
//!
//! 在核对策略的地方顺带计数。汇总搭着本来就有的定时做，不为它另外醒来。经出口上网的不记，免得留下大家访问过哪些网站。
use super::{Access, EPHEMERAL, Life, Line, Policy, Seg};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use wwg_base::{Prefix, is_public};
use wwg_control::flow::Flow;
use wwg_control::view::Target;
use wwg_crypto::NodeId;
use wwg_proto::ip::{self, Info};

/// 每个成员最多同时记这么多条，再多的只计个数。
const MOST: usize = 4096;
/// 还没有结束的连接，隔这么久报一次新增的流量。
const AGAIN: f64 = 300.0;

/// 对全部成员都一样的部分。
#[derive(Debug, Default, PartialEq)]
pub struct Scope {
    pub sizes: bool,
    /// 公网上的这些地址属于这个网络：控制台里写明的网段，和按域名访问时解析出来的。
    pub nets: Vec<Prefix>,
}

struct Run {
    tie: super::Tie,
    id: u64,
    ours: bool,
    life: Life,
    /// 上次报过之后的第一个包和最近一个包的时刻。
    since: f64,
    seen: f64,
    told: Option<f64>,
    drops: u32,
    /// 发、收的包数和字节数。
    sum: [(u64, u64); 2],
}
impl Run {
    fn over(&self, now: f64) -> bool {
        let quiet = match self.life {
            Life::Closing => 5.0,
            Life::Opening | Life::Other => 60.0,
            Life::Tcp => 7200.0,
        };
        now - self.seen >= quiet
    }
}

pub struct Meter {
    scope: Arc<Scope>,
    runs: Vec<Run>,
    index: HashMap<super::Tie, usize>,
    /// 发、收方向上一个包属于第几条。为空的是上一个不必记的。
    last: [Option<(super::Tie, Option<usize>)>; 2],
    lost: u64,
}
impl Meter {
    pub fn new(scope: Arc<Scope>) -> Meter {
        Meter { scope, runs: vec![], index: HashMap::new(), last: [None; 2], lost: 0 }
    }
    pub fn set(&mut self, scope: &Arc<Scope>) {
        if !Arc::ptr_eq(&self.scope, scope) {
            (self.scope, self.last) = (scope.clone(), [None; 2]);
        }
    }

    /// 核对过的一个包。inbound 表示成员发来的，ok 为假是被策略拦下的。
    pub fn note(&mut self, now: f64, pkt: &[u8], inbound: bool, ok: bool, policy: Option<&Policy>, access: &Access) {
        let Some(i) = ip::parse(pkt) else { return };
        let (theirs, ours) = if inbound { (i.src, i.dst) } else { (i.dst, i.src) };
        if i.tail {
            // 后面的分片没有端口，多半跟着刚才那一条。
            if let Some((tie, Some(at))) = self.last[inbound as usize]
                && (tie.0, tie.1) == (theirs, ours)
            {
                self.count(at, now, inbound, i.len);
            }
            return;
        }
        let Some(s) = Seg::read(theirs, ours, i.proto, &pkt[i.l4..i.len], inbound).filter(Seg::lasting) else { return };
        let at = match self.last[inbound as usize] {
            Some((tie, at)) if tie == s.tie && !s.open => at,
            _ => self.find(now, &s, &i, inbound, ok, policy, access),
        };
        self.last[inbound as usize] = Some((s.tie, at));
        let Some(at) = at else { return };
        self.count(at, now, inbound, i.len);
        let r = &mut self.runs[at];
        r.drops = r.drops.saturating_add(!ok as u32);
        r.life = r.life.after(&s);
    }
    fn count(&mut self, at: usize, now: f64, inbound: bool, len: usize) {
        let r = &mut self.runs[at];
        if r.seen <= r.told.unwrap_or(0.0) {
            r.since = now;
        }
        r.seen = now;
        if self.scope.sizes {
            let n = &mut r.sum[inbound as usize];
            *n = (n.0 + 1, n.1 + len as u64);
        }
    }
    #[allow(clippy::too_many_arguments)]
    fn find(&mut self, now: f64, s: &Seg, i: &Info, inbound: bool, ok: bool, policy: Option<&Policy>, access: &Access) -> Option<usize> {
        if let Some(&at) = self.index.get(&s.tie) {
            let old = &self.runs[at];
            // 同样的端口又开始了一次：旧的留到下次一起报。
            if !(s.open && old.life == Life::Closing && now - old.seen > 1.0) {
                return Some(at);
            }
        }
        let inside = |a: IpAddr| {
            let named = |l: &Line| matches!(l.to, Target::Domains(_)) && l.covers(&access.place(a, true));
            !ip::is_group(a)
                && (!is_public(a) || self.scope.nets.iter().chain(&access.nets).any(|n| n.contains(a)) || policy.is_some_and(|p| p.0.iter().any(named)))
        };
        if !inside(i.src) || !inside(i.dst) {
            return None;
        }
        if self.runs.len() >= MOST {
            self.lost += 1;
            return None;
        }
        let (_, _, proto, theirs, ours) = s.tie;
        let ours = ok
            && match proto {
                ip::TCP if s.open => !inbound,
                // 没有见到开头：用系统选的大端口的一方多半是主动的。
                ip::TCP | ip::UDP if (theirs >= EPHEMERAL) != (ours >= EPHEMERAL) => ours >= EPHEMERAL,
                ip::ICMP | ip::ICMP6 => ours == 1,
                _ => !inbound,
            };
        let life = if proto == ip::TCP { Life::Opening } else { Life::Other };
        let id = wwg_base::random_u64();
        self.runs.push(Run { tie: s.tie, id, ours, life, since: now, seen: now, told: None, drops: 0, sum: [(0, 0); 2] });
        self.index.insert(s.tie, self.runs.len() - 1);
        Some(self.runs.len() - 1)
    }

    /// 取出该报的，最多 room 条，其余的下次再报。clock 是 now 对应的 Unix 秒。返回没有记下的条数，有东西可报时才一起报。
    pub fn collect(&mut self, now: f64, clock: f64, peer: NodeId, room: usize, out: &mut Vec<Flow>) -> u64 {
        let most = out.len() + room;
        let index = &self.index;
        let mut at = 0;
        self.runs.retain_mut(|r| {
            let current = index.get(&r.tie) == Some(&at);
            at += 1;
            let over = !current || r.over(now);
            let fresh = r.told.is_none_or(|t| r.seen > t && now - t >= AGAIN);
            if !(over || fresh) || out.len() >= most {
                return true;
            }
            let (theirs, ours, proto, a, b) = r.tie;
            let (a, b) = if matches!(proto, ip::TCP | ip::UDP) { (a, b) } else { (0, 0) };
            let (from, to) = if r.ours { ((ours, b), (theirs, a)) } else { ((theirs, a), (ours, b)) };
            let unix = |t: f64| ((clock - (now - t)) * 1e3) as u64;
            let since = if r.seen > r.told.unwrap_or(0.0) { r.since } else { r.seen };
            let [tx, rx] = std::mem::take(&mut r.sum);
            let (start, drops) = (r.told.is_none(), std::mem::take(&mut r.drops));
            let (since, until) = (unix(since), unix(r.seen));
            out.push(Flow { id: r.id, peer, from, to, proto, ours: r.ours, since, until, start, end: over, drops, rx, tx, name: String::new() });
            r.told = Some(now);
            !over
        });
        self.index = self.runs.iter().enumerate().map(|(i, r)| (r.tie, i)).collect();
        self.last = [None; 2];
        if out.is_empty() { 0 } else { std::mem::take(&mut self.lost) }
    }
}
