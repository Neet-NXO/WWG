//! 核对成员发来的包：来源不能冒充别人，目的只能是本机允许到达的地方；用了控制台的，还要按策略核对协议和端口。
//!
//! 策略说的是谁可以发起。本机发起的连接，回来的包凭记录放行，所以本机发出的包也要在这里过一遍；
//! 没有策略，或者策略对它不限协议和端口时，两个方向都不做记录。
mod flows;

use crate::names::matches;
use crate::table::PeerId;
use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{BuildHasher, BuildHasherDefault, RandomState};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use wwg_base::{Prefix, is_public};
use wwg_control::Lpm;
use wwg_control::view::{Proto, Target, View, Who};
use wwg_crypto::NodeId;
use wwg_proto::ip::{self, Info};

pub use flows::{Meter, Scope};

/// 本机允许别的成员经自己到达哪里。只有成员表批准了、本机也愿意提供的才算。
#[derive(Default, Debug)]
pub struct Access {
    /// 不核对，测速用。
    pub open: bool,
    /// 本机的隧道地址。
    pub own: Vec<IpAddr>,
    /// 本机正在转发的网段。
    pub nets: Vec<Prefix>,
    /// 当出口：IPv4、IPv6。只通往公网，出口所在的内网要另外批准。
    pub exit: [bool; 2],
    /// 本机直连的网段。
    pub local: Vec<Prefix>,
    /// 代别人解析域名：发到 own 的 DNS 查询由本程序回答，不交给系统。不当出口时只替借用本机地址的成员解析。
    pub dns: bool,
    /// 本机的地址借给了谁：它以这些地址为来源时，整个公网都可以去，包括本机直连的那一段。
    pub lent: Vec<(IpAddr, PeerId)>,
    /// 从谁那里借来的地址：公网上谁都可以发来，由出借者转交。
    pub loans: Vec<(IpAddr, PeerId)>,
    /// 替别人解析过的域名：地址，和指向它的各个域名及其解析的时刻。规则按域名写时靠它核对。
    pub names: HashMap<IpAddr, Vec<(String, f64)>>,
}
impl Access {
    /// 本机的隧道地址，或借来的地址。
    pub fn mine(&self, a: IpAddr) -> bool {
        self.own.contains(&a) || self.loans.iter().any(|l| l.0 == a)
    }
    pub fn allows(&self, dst: IpAddr) -> bool {
        self.open || self.mine(dst) || self.nets.iter().any(|n| n.contains(dst)) || self.outside(dst)
    }
    /// 可以经本机去那里上网。
    fn outside(&self, dst: IpAddr) -> bool {
        self.exit[dst.is_ipv6() as usize] && is_public(dst) && !self.near(dst)
    }
    fn near(&self, a: IpAddr) -> bool {
        self.local.iter().any(|n| n.contains(a))
    }
    /// 出口能不能送来自称出自这里的包。运营商内部的路由器常用私网地址报告“需要分片”，不能一概拒绝。
    fn abroad(&self, src: IpAddr) -> bool {
        let odd = match src {
            IpAddr::V4(a) => a.is_loopback() || a.is_link_local() || a.is_multicast() || a.octets()[0] == 0 || a.is_broadcast(),
            IpAddr::V6(a) => a.is_loopback() || a.is_unicast_link_local() || a.is_multicast() || a.is_unspecified(),
        };
        self.open || !odd && !self.near(src)
    }
    /// 以借来的地址为来源的包，要交给出借者才能出去；去往成员和选用的内网的除外。
    #[inline]
    pub fn lender(&self, pkt: &[u8], lpm: &Lpm<PeerId>) -> Option<PeerId> {
        if self.loans.is_empty() {
            return None;
        }
        let (src, dst) = (src_of(pkt)?, dst_of(pkt)?);
        let via = self.loans.iter().find(|l| l.0 == src)?.1;
        (is_public(dst) || !ip::is_group(dst) && lpm.lookup(dst).is_empty()).then_some(via)
    }
}

// ---------------------------------------------------------------- 策略

/// 一个包要去的地方。
struct Place<'a> {
    addr: IpAddr,
    /// 本机的隧道地址，或者组播。
    me: bool,
    /// 桥接在本机后面的设备。
    behind: bool,
    /// 经本机去往公网。
    public: bool,
    /// 发往本机的域名查询由本程序回答。
    dns: bool,
    /// 解析到这里的域名。
    names: &'a [(String, f64)],
}
impl Access {
    fn place(&self, addr: IpAddr, here: bool) -> Place<'_> {
        let me = self.own.contains(&addr) || ip::is_group(addr);
        Place { addr, me, behind: !here && !me, public: here && !me && self.outside(addr), dns: self.dns, names: self.names.get(&addr).map_or(&[], |v| v) }
    }
}

/// 一条规则去掉来源之后的部分。
#[derive(Clone, Debug)]
struct Line {
    to: Target,
    proto: Proto,
    ports: Arc<[(u16, u16)]>,
    deny: bool,
}
impl Line {
    fn whole(&self) -> bool {
        self.proto == Proto::All && self.ports.is_empty()
    }
    fn covers(&self, at: &Place) -> bool {
        match &self.to {
            // 桥接在后面的设备没有单独的规则：能随意访问本机的才能访问它们。
            Target::Me => at.me || at.behind && (self.deny || self.whole()),
            Target::Net(p) => !at.me && p.contains(at.addr),
            Target::Internet => at.public,
            Target::Domains(d) => !at.me && at.names.iter().any(|n| d.iter().any(|d| matches(&n.0, d))),
        }
    }
    fn fits(&self, proto: u8, port: Option<u16>) -> bool {
        let same = match self.proto {
            Proto::All => true,
            Proto::Tcp => proto == ip::TCP,
            Proto::Udp => proto == ip::UDP,
            Proto::Icmp => matches!(proto, ip::ICMP | ip::ICMP6),
        };
        same && (self.ports.is_empty() || port.is_some_and(|p| self.ports.iter().any(|r| (r.0..=r.1).contains(&p))))
    }
}

/// 适用于某个成员的各条规则。
#[derive(Debug)]
pub struct Policy(Vec<Line>);
impl Policy {
    /// 去这里的包，不论什么协议和端口都放行。
    fn free(&self, at: &Place) -> bool {
        let mut any = false;
        for l in self.0.iter().filter(|l| l.covers(at)) {
            if l.deny {
                return false;
            }
            any |= l.whole();
        }
        any
    }
    fn allows(&self, at: &Place, proto: u8, port: Option<u16>) -> bool {
        // 可以经本机上网的，也可以请本机解析域名。只能去某些域名的，用 UDP 来问，由本程序核对问的是什么。
        let helps = |l: &Line| !l.deny && (l.to == Target::Internet || proto == ip::UDP && matches!(l.to, Target::Domains(_)));
        let asks = at.dns && at.me && port == Some(53) && self.0.iter().any(helps);
        let mut any = asks;
        for l in self.0.iter().filter(|l| l.covers(at) && l.fits(proto, port)) {
            if l.deny {
                return false;
            }
            any = true;
        }
        any
    }
}

impl Policy {
    /// 可以请本机解析这个域名。
    fn may_ask(&self, name: &str) -> bool {
        let hit = |l: &&Line| matches!(&l.to, Target::Domains(d) if d.iter().any(|d| matches(name, d)));
        let mut any = self.0.iter().any(|l| !l.deny && l.to == Target::Internet);
        for l in self.0.iter().filter(hit) {
            if l.deny && l.whole() {
                return false;
            }
            any |= !l.deny;
        }
        any
    }
}

/// 整理好的全部规则。来源相同的成员共用一份，一千个成员也占不了多少内存。
pub struct Filter {
    from: Vec<(HashSet<NodeId>, bool)>,
    lines: Vec<Line>,
    made: HashMap<Vec<u16>, Arc<Policy>>,
}
impl Filter {
    pub fn new(v: &View) -> Filter {
        let from = |w: &Who| match w {
            Who::Only(v) => (v.iter().copied().collect(), true),
            Who::AllBut(v) => (v.iter().copied().collect(), false),
        };
        let to = |t: &Target| if let Target::Domains(d) = t { Target::Domains(d.iter().map(|d| d.to_ascii_lowercase()).collect()) } else { t.clone() };
        let line = |r: &wwg_control::view::Rule| Line { to: to(&r.to), proto: r.proto, ports: r.ports.clone().into(), deny: r.deny };
        Filter { from: v.rules.iter().map(|r| from(&r.from)).collect(), lines: v.rules.iter().map(line).collect(), made: HashMap::new() }
    }
    pub fn of(&mut self, id: &NodeId) -> Arc<Policy> {
        let hit = |x: &(usize, &(HashSet<NodeId>, bool))| x.1.0.contains(id) == x.1.1;
        let key: Vec<u16> = self.from.iter().enumerate().filter(hit).map(|x| x.0 as u16).collect();
        let lines = &self.lines;
        self.made.entry(key).or_insert_with_key(|k| Arc::new(Policy(k.iter().map(|i| lines[*i as usize].clone()).collect()))).clone()
    }
}

// ---------------------------------------------------------------- 连接

/// 每个成员最多记这么多条连接。超出时先挤掉它发起的，再挤掉最久没有动静的。
const MOST: usize = 16_384;
/// 记住这么多个分了片的包，后面的片跟着第一片走。
const PARTS: usize = 32;
/// 连续的包属于同一条连接时，隔这么久才更新一次记录。
const FRESH: f64 = 1.0;
/// 系统给主动连接选的端口从这里开始。
const EPHEMERAL: u16 = 32_768;

/// 一条连接，从成员的一侧看：对方地址、本机一侧的地址、协议、两边的端口。
/// ping 没有端口，前一个是它的编号，后一个说明是谁发起的：双方可以同时用同一个编号。
type Tie = (IpAddr, IpAddr, u8, u16, u16);

/// 一条连接的记录。键是带随机密钥的散列，别人凑不出相同的。
struct Entry {
    /// 最近一次有包的时刻，秒。
    at: u32,
    /// 对方发起的，依据哪一版规则放行。规则变了要重新核对。
    rev: u16,
    ours: bool,
    life: Life,
}
/// 决定没有动静时留多久。
#[derive(Clone, Copy, PartialEq)]
enum Life {
    Opening,
    Tcp,
    Closing,
    Other,
}
impl Life {
    fn after(self, s: &Seg) -> Life {
        match self {
            _ if s.tie.2 != ip::TCP => self,
            // 开始关闭之后，剩下的包不让它重新留得久，新的 SYN 才会。
            _ if s.close => Life::Closing,
            _ if s.open => Life::Opening,
            Life::Closing => Life::Closing,
            _ => Life::Tcp,
        }
    }
}
impl Entry {
    fn new(now: u32, s: &Seg, ours: bool, rev: u16) -> Entry {
        let mut e = Entry { at: now, rev, ours, life: if s.tie.2 == ip::TCP { Life::Tcp } else { Life::Other } };
        e.touch(now, s);
        e
    }
    fn alive(&self, now: u32) -> bool {
        let most = match self.life {
            Life::Opening | Life::Closing => 120,
            Life::Tcp => 86_400,
            Life::Other => 180,
        };
        now.saturating_sub(self.at) < most
    }
    fn touch(&mut self, now: u32, s: &Seg) {
        (self.at, self.life) = (now, self.life.after(s));
    }
}

/// 从一个包里读出的内容。
struct Seg {
    tie: Tie,
    /// 目的端口；没有端口的协议为空。
    port: Option<u16>,
    /// TCP 里发起连接的那个包。
    open: bool,
    close: bool,
}
impl Seg {
    /// body 是传输层头，至少要有前 8 字节；从差错报文里取出的只有这么多。inbound 表示成员发来的。
    fn read(theirs: IpAddr, ours: IpAddr, proto: u8, body: &[u8], inbound: bool) -> Option<Seg> {
        let word = |at: usize| Some(u16::from_be_bytes(*body.get(at..)?.first_chunk()?));
        let mut s = Seg { tie: (theirs, ours, proto, 0, 0), port: None, open: false, close: false };
        match proto {
            ip::TCP | ip::UDP => {
                let (from, to) = (word(0)?, word(2)?);
                (s.tie.3, s.tie.4) = if inbound { (from, to) } else { (to, from) };
                s.port = Some(to);
                if let (ip::TCP, Some(f)) = (proto, body.get(13)) {
                    (s.open, s.close) = (f & 0x12 == 2, f & 5 != 0);
                }
            }
            ip::ICMP | ip::ICMP6 => {
                let ask = match (proto, body.first()?) {
                    (ip::ICMP, 8) | (ip::ICMP6, 128) => true,
                    (ip::ICMP, 0) | (ip::ICMP6, 129) => false,
                    _ => return Some(s),
                };
                (s.tie.3, s.tie.4) = (word(4)?, 1 + (ask == inbound) as u16);
            }
            _ => {}
        }
        Some(s)
    }
    /// ICMP 里只有询问和应答成为连接。
    fn lasting(&self) -> bool {
        !matches!(self.tie.2, ip::ICMP | ip::ICMP6) || self.tie.4 != 0
    }
}
/// 差错报文说的是本机发出的哪个包。
fn about(pkt: &[u8], i: &Info) -> Option<Seg> {
    if !is_error(i, pkt) {
        return None;
    }
    let p = pkt.get(i.l4 + 8..i.len)?;
    let (proto, at) = if p.first()? >> 4 == 4 { (*p.get(9)?, (p[0] & 15) as usize * 4) } else { (*p.get(6)?, 40) };
    Seg::read(dst_of(p)?, src_of(p)?, proto, p.get(at..)?, false)
}

/// 键已经是散列。
#[derive(Default)]
struct Plain(u64);
impl std::hash::Hasher for Plain {
    fn write(&mut self, _: &[u8]) {
        unreachable!("键都是 u64")
    }
    fn write_u64(&mut self, x: u64) {
        self.0 = x;
    }
    fn finish(&self) -> u64 {
        self.0
    }
}

/// 一个成员适用的规则，和与它之间的连接。
struct Strict {
    policy: Arc<Policy>,
    rev: u16,
    seed: RandomState,
    ties: HashMap<u64, Entry, BuildHasherDefault<Plain>>,
    /// 记录多到这个数时，先清理过期的。
    mark: usize,
    /// 上一个放行的包属于哪条连接，在什么时刻之前不必再查；收、发各一个。
    last: [(Option<Tie>, f64); 2],
    /// 放行了第一片的：来源、目的、标识。
    parts: VecDeque<(IpAddr, IpAddr, u32)>,
}
impl Strict {
    fn new(policy: Arc<Policy>) -> Strict {
        Strict { policy, rev: 1, seed: RandomState::new(), ties: HashMap::default(), mark: 64, last: [(None, 0.0); 2], parts: VecDeque::new() }
    }
    fn set(&mut self, policy: Arc<Policy>) {
        if !Arc::ptr_eq(&self.policy, &policy) {
            (self.policy, self.rev) = (policy, self.rev.wrapping_add(1));
            self.parts.clear();
        }
    }
    /// 与上一个放行的包属于同一条连接。
    #[inline]
    fn again(&self, now: f64, s: &Seg, inbound: bool) -> bool {
        let (tie, until) = &self.last[inbound as usize];
        !s.open && !s.close && now < *until && *tie == Some(s.tie)
    }
    /// 与上一个放行的包属于同一条连接，不必再查。
    #[inline]
    fn known(&self, now: f64, pkt: &[u8]) -> bool {
        self.last[1].0.is_some()
            && ip::parse(pkt)
                .filter(|i| !i.frag)
                .and_then(|i| Seg::read(i.src, i.dst, i.proto, &pkt[i.l4..i.len], true))
                .is_some_and(|s| self.again(now, &s, true))
    }
    /// 成员发来的包，地址已经核对过。
    fn received(&mut self, now: f64, pkt: &[u8], at: &Place) -> bool {
        let Some(i) = ip::parse(pkt) else { return false };
        if i.tail {
            return self.parts.contains(&(i.src, i.dst, i.id));
        }
        let Some(s) = Seg::read(i.src, i.dst, i.proto, &pkt[i.l4..i.len], true) else { return false };
        if self.about(pkt, &i) {
            return true;
        }
        let (secs, key, rev) = (now as u32, self.seed.hash_one(s.tie), self.rev);
        let old = self.ties.get_mut(&key).filter(|e| e.alive(secs));
        let ok = match old {
            // 不能借本机发起的连接再发起一次。
            Some(e) if !(e.ours && s.open) && (e.ours || e.rev == rev) => {
                e.touch(secs, &s);
                true
            }
            old => {
                let ok = self.policy.allows(at, i.proto, s.port);
                match old {
                    // 不许了也留着它：本机的程序还在发的包，不能被当成是本机发起的。
                    Some(e) if !ok && !e.ours => e.at = secs,
                    _ if ok && s.lasting() => self.put(secs, key, Entry::new(secs, &s, false, rev)),
                    _ => {}
                }
                ok
            }
        };
        if ok {
            self.last[1] = (Some(s.tie), now + FRESH);
            if i.frag {
                self.parts.truncate(PARTS - 1);
                self.parts.push_front((i.src, i.dst, i.id));
            }
        }
        ok
    }
    /// 说的是本机发起的，或者放行过的连接。
    fn about(&self, pkt: &[u8], i: &Info) -> bool {
        about(pkt, i).is_some_and(|s| self.ties.contains_key(&self.seed.hash_one(s.tie)))
    }
    /// 发给成员的包。
    fn sent(&mut self, now: f64, pkt: &[u8], access: &Access) {
        let Some(i) = ip::parse(pkt).filter(|i| !i.tail) else { return };
        let Some(s) = Seg::read(i.dst, i.src, i.proto, &pkt[i.l4..i.len], false) else { return };
        if self.again(now, &s, false) || !s.lasting() {
            return;
        }
        self.last[0] = (Some(s.tie), now + FRESH);
        if self.policy.free(&access.place(i.src, true)) {
            return; // 回来的包不看端口就放行
        }
        let (secs, key) = (now as u32, self.seed.hash_one(s.tie));
        match self.ties.get_mut(&key).filter(|e| e.alive(secs)) {
            Some(e) if e.ours || !s.open => e.touch(secs, &s),
            _ => {
                let ours = match i.proto {
                    // 没有见过它的开头：程序重启过，或者以前不必记录。多半是主动的一方用了系统选的大端口。
                    // 猜成对方发起的，下次收到时按规则核对，不会因此放行本来不许的。
                    ip::TCP => s.open || s.tie.4 >= EPHEMERAL && s.tie.4 > s.tie.3,
                    ip::ICMP | ip::ICMP6 => s.tie.4 == 1,
                    _ => true,
                };
                self.put(secs, key, Entry::new(secs, &s, ours, self.rev.wrapping_sub(1)));
            }
        }
    }
    fn put(&mut self, now: u32, key: u64, e: Entry) {
        if self.ties.len() >= self.mark {
            self.ties.retain(|_, e| e.alive(now));
            if self.ties.len() >= MOST {
                let mut all: Vec<_> = self.ties.values().map(|e| (e.ours, e.at)).collect();
                let mut n = all.len() / 8;
                let last = *all.select_nth_unstable(n).1;
                self.ties.retain(|_, e| {
                    let out = n > 0 && (e.ours, e.at) <= last;
                    n -= out as usize;
                    !out
                });
            }
            self.mark = (self.ties.len() * 2).clamp(64, MOST);
        }
        self.ties.insert(key, e);
    }
    fn tidy(&mut self, now: u32) {
        self.ties.retain(|_, e| e.alive(now));
        if self.ties.capacity() > 256 && self.ties.capacity() / 8 > self.ties.len() {
            self.ties.shrink_to_fit();
        }
    }
}

// ---------------------------------------------------------------- 核对

/// 核对一个成员发来的包。记住上一对通过的地址，连续的包不必再查表。
#[derive(Default)]
pub struct Guard {
    v4: Option<[u8; 8]>,
    v6: Option<[u8; 32]>,
    pub denied: u64,
    /// 其中被策略拦下的。
    blocked: u64,
    /// 没有策略时为空，只看地址。
    strict: Option<Box<Strict>>,
    /// 管理员没有要求记录流量时为空。
    pub meter: Option<Box<Meter>>,
}
impl Guard {
    pub fn may_ask(&self, name: &str) -> bool {
        self.strict.as_deref().is_none_or(|s| s.policy.may_ask(name))
    }
    /// here 为假表示这一帧不是交给本机的（桥接到别的设备，或者组播），目的地址另由二层核对。
    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub fn check(&mut self, now: f64, frame: &[u8], here: bool, peer: PeerId, lpm: &Lpm<PeerId>, nets: &[Prefix], access: &Access) -> bool {
        let before = self.blocked;
        let ok = self.judge(now, frame, here, peer, lpm, nets, access);
        // 来源不对的不记：那不是它自称的那台设备。
        if self.meter.is_some() && (ok || self.blocked != before) {
            self.note(now, frame, true, ok, access);
        }
        ok
    }
    fn note(&mut self, now: f64, pkt: &[u8], inbound: bool, ok: bool, access: &Access) {
        if let Some(m) = &mut self.meter {
            m.note(now, pkt, inbound, ok, self.strict.as_deref().map(|s| &*s.policy), access);
        }
    }
    #[inline]
    #[allow(clippy::too_many_arguments)]
    fn judge(&mut self, now: f64, frame: &[u8], here: bool, peer: PeerId, lpm: &Lpm<PeerId>, nets: &[Prefix], access: &Access) -> bool {
        let (src, dst): (IpAddr, IpAddr) = match frame.first().map(|x| x >> 4) {
            Some(4) => {
                let Some(a) = frame.get(12..).and_then(|x| x.first_chunk::<8>()) else { return false };
                if here && self.v4 == Some(*a) {
                    return true;
                }
                (Ipv4Addr::new(a[0], a[1], a[2], a[3]).into(), Ipv4Addr::new(a[4], a[5], a[6], a[7]).into())
            }
            Some(6) => {
                let Some(a) = frame.get(8..).and_then(|x| x.first_chunk::<32>()) else { return false };
                if here && self.v6 == Some(*a) {
                    return true;
                }
                let part = |i: usize| Ipv6Addr::from(<[u8; 16]>::try_from(&a[i..i + 16]).expect("长度固定")).into();
                (part(0), part(16))
            }
            _ => return false,
        };
        if self.strict.as_deref().is_some_and(|s| s.known(now, frame)) {
            return true;
        }
        self.look(now, frame, (src, dst), here, peer, lpm, nets, access)
    }
    #[allow(clippy::too_many_arguments)]
    fn look(
        &mut self,
        now: f64,
        frame: &[u8],
        (src, dst): (IpAddr, IpAddr),
        here: bool,
        peer: PeerId,
        lpm: &Lpm<PeerId>,
        nets: &[Prefix],
        access: &Access,
    ) -> bool {
        if here && access.loans.contains(&(dst, peer)) {
            let all = lpm.lookup(src);
            let ok = access.abroad(src) && (is_public(src) || all.is_empty() || all.contains(&peer));
            return self.settle(ok, frame, src);
        }
        // 正在使用的出口可以送来公网地址的包，但不能冒用其他成员的地址，查表正好区分。
        // 途中的路由器报告差错时用的是它自己的地址，只看出错的那个包是不是发往这个对端的。它不留在记忆里。
        if here && !lpm.lookup(src).contains(&peer) && failed(frame).is_some_and(|to| lpm.lookup(to).contains(&peer)) {
            let known = |s: &Strict| s.policy.free(&access.place(dst, true)) || ip::parse(frame).is_some_and(|i| s.about(frame, &i));
            let ok = access.abroad(src) && access.own.contains(&dst) && self.strict.as_deref().is_none_or(known);
            self.denied += !ok as u64;
            return ok;
        }
        // 借用者以借来的地址去公网，是单独批准的，与策略无关。
        let lent = is_public(dst) && access.lent.contains(&(src, peer));
        let ok = lpm.lookup(src).contains(&peer) && (nets.iter().any(|n| n.contains(src)) || access.abroad(src)) && (!here || lent || access.allows(dst));
        if ok
            && !lent
            && let Some(s) = &mut self.strict
        {
            let at = access.place(dst, here);
            if !s.policy.free(&at) {
                let ok = s.received(now, frame, &at);
                self.denied += !ok as u64;
                self.blocked += !ok as u64;
                return ok;
            }
        }
        if ok && !here {
            return true;
        }
        self.settle(ok, frame, src)
    }
    /// 记下结果。只用于交给本机的包。
    fn settle(&mut self, ok: bool, frame: &[u8], src: IpAddr) -> bool {
        if !ok {
            self.denied += 1;
        } else if src.is_ipv4() {
            self.v4 = frame[12..].first_chunk().copied();
        } else {
            self.v6 = frame[8..].first_chunk().copied();
        }
        ok
    }
    /// 发给这个成员的包，记下它属于哪条连接。
    #[inline]
    pub fn sent(&mut self, now: f64, pkt: &[u8], peer: PeerId, access: &Access) {
        self.note(now, pkt, false, true, access);
        let Some(s) = &mut self.strict else { return };
        // 借用的地址两个方向都不受策略限制。外面随便什么人都可以来找它，不能让这些占满记录。
        let free = |list: &[(IpAddr, PeerId)], a: Option<IpAddr>| !list.is_empty() && a.is_some_and(|a| list.contains(&(a, peer)));
        if !free(&access.loans, src_of(pkt)) && !free(&access.lent, dst_of(pkt)) {
            s.sent(now, pkt, access);
        }
    }
    /// 成员表、本机的设置或策略变了，之前通过的不再算数。
    pub fn reset(&mut self, policy: Option<Arc<Policy>>) {
        (self.v4, self.v6) = (None, None);
        self.strict.iter_mut().for_each(|s| s.last = Default::default());
        match (&mut self.strict, policy) {
            (Some(s), Some(p)) => s.set(p),
            (s, p) => *s = p.map(|p| Box::new(Strict::new(p))),
        }
    }
    /// 要不要记录流量。不再要求时，还没有报的也丢掉。
    pub fn log(&mut self, scope: Option<&Arc<Scope>>) {
        match (&mut self.meter, scope) {
            (Some(m), Some(s)) => m.set(s),
            (m, s) => *m = s.map(|s| Box::new(Meter::new(s.clone()))),
        }
    }
    #[cfg(test)]
    pub fn count(&self) -> usize {
        self.strict.as_ref().map_or(0, |s| s.ties.len())
    }
    /// 隔几十秒调用一次，清理早已结束的连接。
    pub fn tidy(&mut self, now: f64) {
        if let Some(s) = self.strict.as_mut().filter(|s| !s.ties.is_empty()) {
            s.tidy(now as u32);
        }
    }
}

fn is_error(i: &Info, pkt: &[u8]) -> bool {
    !i.frag && matches!((i.proto, pkt.get(i.l4)), (ip::ICMP, Some(3 | 11 | 12)) | (ip::ICMP6, Some(1..=4)))
}
/// ICMP 差错报文所说的那个包原来发往哪里。不是差错报文时为空。
fn failed(pkt: &[u8]) -> Option<IpAddr> {
    let i = ip::parse(pkt)?;
    if is_error(&i, pkt) { dst_of(pkt.get(i.l4 + 8..i.len)?) } else { None }
}
/// 来源地址，只看固定位置。
#[inline]
pub fn src_of(p: &[u8]) -> Option<IpAddr> {
    Some(match p.first()? >> 4 {
        4 => Ipv4Addr::from(*p.get(12..)?.first_chunk::<4>()?).into(),
        6 => Ipv6Addr::from(*p.get(8..)?.first_chunk::<16>()?).into(),
        _ => return None,
    })
}
/// 目的地址，只看固定位置。
#[inline]
pub fn dst_of(p: &[u8]) -> Option<IpAddr> {
    Some(match p.first()? >> 4 {
        4 => Ipv4Addr::from(*p.get(16..)?.first_chunk::<4>()?).into(),
        6 => Ipv6Addr::from(*p.get(24..)?.first_chunk::<16>()?).into(),
        _ => return None,
    })
}
/// 看起来是不是发往 DNS 端口的 UDP。只看固定位置：带选项、扩展头或者分了片的查询不存在。
#[inline]
pub fn is_query(p: &[u8]) -> bool {
    let (proto, port) = if p[0] >> 4 == 4 { (p.get(9), p.get(22..24)) } else { (p.get(6), p.get(42..44)) };
    proto == Some(&ip::UDP) && port == Some(&[0, 53]) && (p[0] >> 4 == 6 || p[0] == 0x45 && p[6] & 0x3F == 0 && p[7] == 0)
}
