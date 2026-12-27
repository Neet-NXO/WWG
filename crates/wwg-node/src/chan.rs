//! 与一个对端之间的会话：密钥、链路、路径，以及链路要用到的收发接口。
use crate::guard::{Access, Guard, dst_of, is_query};
use crate::relay::Circuits;
use crate::table::{FastMap, PeerId, Via};
use std::net::{IpAddr, SocketAddr};
use wwg_base::{Buf, Prefix, rand_range};
use wwg_carrier::{Kind, Tx};
use wwg_control::Lpm;
use wwg_crypto::{HEAD, Replay, Session, TAG};
use wwg_link::{Link, Outlet, Sink};
use wwg_proto::l2::{self, Ether, Mac};
use wwg_proto::stream::Stream;
use wwg_proto::{ip, wire};
use wwg_tun::Tun;

/// 头 8 + 标签 16。
pub const SEAL: usize = HEAD + TAG;
/// 内层帧的上限：虚拟网卡的 MTU。
pub const MTU: usize = 1420;
/// 路径给内层帧的上限：IPv4 上的 UDP 直连、路径 MTU 为 1500 时正好这么多。比网卡的 MTU 多出的部分，桥接的以太帧用得上。
const MOST: usize = 1440;

/// 一条已经验证的路径。
pub struct Route {
    pub via: Via,
    pub kind: Kind,
    /// 外层是 IPv6。
    pub v6: bool,
    /// 地址和承载都相同、只有端口不同的一组。
    pub group: u32,
    /// 套接字只属于这条路径，移除时一起关闭。
    pub own: bool,
    /// 外层包长上限，含 IP 头。
    pub pmtu: u16,
    pub born: f64,
    /// 最近一次得到 PONG 的时刻：那时两个方向都通。
    pub answered: f64,
    /// 对端看到的本机地址。
    pub seen_as: Option<SocketAddr>,
    /// 路径 MTU 探测。同一组的路径只探测第一条，其余的沿用结果。
    pub sizer: Option<Box<Sizer>>,
}
pub struct Sizer {
    pub pmtu: wwg_proto::pmtu::Pmtu,
    /// 还没有结果的探测包：令牌、大小、发出时刻。
    pub sent: Vec<(u64, usize, f64)>,
}
impl Route {
    /// 外层包比正文多出的字节数。
    pub fn overhead(&self) -> usize {
        let ip = if self.v6 { 40 } else { 20 };
        let carrier = match self.kind {
            Kind::Udp => 8,
            Kind::Raw => 0,
            Kind::Tcp => 32 + 2,
            Kind::Tls => 32 + 2 + 22,
        };
        ip + carrier + SEAL + if self.via.circuit != 0 { HEAD } else { 0 }
    }
    /// 每个包单独成为一个 UDP 包时，正文以外的字节数。经中继时，靠近本机的一段即使是 TCP，
    /// 到对端的那一段多半仍是 UDP，也按它算。
    pub fn frame(&self) -> usize {
        let ip = if self.v6 { 40 } else { 20 };
        ip + 8 + SEAL + if self.via.circuit != 0 { HEAD } else { 0 }
    }
    /// 放得下的内层帧长度。修复包比源包多 8 字节，也要放得下。
    pub fn mtu(&self) -> usize {
        // TCP、TLS 自己切分，记录多长都行。与 UDP 一样长，换过去时已经发出的包才能原样重发。
        if self.via.circuit == 0 && matches!(self.kind, Kind::Tcp | Kind::Tls) {
            return MOST;
        }
        MOST.min((self.pmtu as usize).saturating_sub(self.frame() + 8))
    }
}

pub struct Chan {
    pub link: Link,
    pub boot: u64,
    pub peer_boot: u64,
    pub replay: Replay,
    /// 各次握手得到的密钥，最后一个用于发送；其余的只用来接收路上的包，到时间就删除。
    pub sessions: Vec<(Session, f64)>,
    /// 最近一次握手所用的密钥：NOK，或加入密钥。
    pub key: wwg_crypto::Key,
    pub stream: Stream,
    pub routes: Vec<Option<Route>>,
    pub by_via: FastMap<Via, u16>,
    last_via: (Via, u16),
    pub probes: Vec<crate::dial::Probe>,
    pub asked: crate::dial::Asked,
    /// 正在连接的 TCP、TLS。
    pub streams: Vec<wwg_carrier::SockId>,
    pub born: f64,
    pub last_rx: f64,
    /// 最近一次收发内层数据，不含控制。
    pub last_data: f64,
    /// 最近一次从网卡收到要发给它的包。
    pub last_out: f64,
    /// 有流量时到这个时刻换钥；一直连着却没有流量的，到 stale 再换。
    pub rekey: f64,
    pub stale: f64,
    /// 从何时起想换钥却还没有换成，0 为没有。
    pub overdue: f64,
    /// 下次做杂事、处理可靠流的时刻。
    pub chores: f64,
    pub flow: f64,
    pub extra: crate::dial::Extra,
    pub alive: crate::dial::Alive,
    /// 可靠流：上次看到对端确认到哪里、从何时起没有进展、上次因此（或因大包丢失）重测路径 MTU 的时刻。
    pub stuck: (Option<u64>, f64, f64),
    pub punch: Option<Box<crate::dial::Punching>>,
    pub load: Load,
    pub test: Option<Box<crate::test::Test>>,
    /// 应对端要求正在发送的测试负载。
    pub serving: Option<Box<crate::test::Gen>>,
    /// 正在请对端停下，不再发测试负载。
    pub halt: Option<crate::test::Halt>,
    /// 以太头的处理。TAP 模式从一开始就有；TUN 模式只在对端转来桥接的帧时才建立。
    pub ether: Option<Box<Ether>>,
    pub tap: bool,
}

/// 收到的测试负载。
#[derive(Default, Clone, Copy, Debug)]
pub struct Load {
    pub count: u64,
    pub bytes: u64,
}

impl Chan {
    /// 发出去的包多久没有任何回音，就断定原来的路不通了。
    pub fn patience(&self) -> f64 {
        (3.0 * self.link.srtt() + 0.1).clamp(0.3, 2.0)
    }
    /// 刚得到新的密钥，定下次更换的时刻。
    pub fn renew(&mut self, now: f64) {
        self.rekey = now + rand_range(300.0, 900.0);
        self.stale = now + rand_range(3.0, 8.0) * 3600.0;
        self.overdue = 0.0;
    }
    pub fn new(now: f64, link: Link, session: Session, key: wwg_crypto::Key, boot: u64, peer_boot: u64) -> Chan {
        let mut c = Chan {
            link,
            boot,
            peer_boot,
            replay: Replay::new(),
            sessions: vec![(session, f64::INFINITY)],
            key,
            stream: Stream::default(),
            routes: vec![],
            by_via: FastMap::default(),
            last_via: (Via::relay(0), u16::MAX),
            probes: vec![],
            asked: Default::default(),
            streams: vec![],
            born: now,
            last_rx: now,
            last_data: now,
            last_out: 0.0,
            rekey: 0.0,
            stale: 0.0,
            overdue: 0.0,
            chores: now,
            flow: now,
            extra: Default::default(),
            alive: Default::default(),
            stuck: (None, now, 0.0),
            punch: None,
            load: Load::default(),
            test: None,
            serving: None,
            halt: None,
            ether: None,
            tap: false,
        };
        c.renew(now);
        c
    }
    #[inline]
    pub fn session(&self, index: u32) -> Option<&Session> {
        self.sessions.iter().rev().map(|x| &x.0).find(|s| s.local == index)
    }
    #[inline]
    pub fn session_mut(&mut self, index: u32) -> Option<&mut Session> {
        self.sessions.iter_mut().rev().map(|x| &mut x.0).find(|s| s.local == index)
    }
    /// 路径编号；还不认识的地址为 u16::MAX。
    #[inline]
    pub fn path(&mut self, via: &Via) -> u16 {
        if self.last_via.0 != *via {
            self.last_via = (*via, self.by_via.get(via).copied().unwrap_or(u16::MAX));
        }
        self.last_via.1
    }
    pub fn set_path(&mut self, id: u16, r: Route) {
        self.last_via.1 = u16::MAX;
        self.last_via.0 = Via::relay(0);
        self.by_via.insert(r.via, id);
        if self.routes.len() <= id as usize {
            self.routes.resize_with(id as usize + 1, || None);
        }
        self.routes[id as usize] = Some(r);
    }
    pub fn drop_path(&mut self, id: u16) -> Option<Route> {
        let r = self.routes.get_mut(id as usize)?.take()?;
        self.by_via.remove(&r.via);
        self.last_via = (Via::relay(0), u16::MAX);
        Some(r)
    }
    /// 这一帧里的 IP 包最长能有多长。
    pub fn room(&self, frame: &[u8]) -> usize {
        let extra = self.ether.as_ref().filter(|_| self.tap).map_or(0, |e| e.extra(frame));
        MTU.min(self.link.mtu().saturating_sub(extra))
    }
    pub fn iter(&self) -> impl Iterator<Item = (u16, &Route)> {
        self.routes.iter().enumerate().filter_map(|(i, r)| Some((i as u16, r.as_ref()?)))
    }
}

/// 加密一个包并排进发送批次。
#[inline]
pub fn transmit(tx: &mut Tx, s: &mut Session, circuits: &mut Circuits, via: &Via, class: u8, pn: u64, body: &[u8]) {
    let n = body.len() + SEAL;
    if via.circuit == 0 {
        if let Some(out) = tx.slot(via.sock, via.to, class as usize, n) {
            s.seal(class, pn, body, out);
        }
    } else if let Some(c) = circuits.get_mut(via.circuit)
        && let Some(out) = tx.slot(c.sock, c.to, class as usize, n + HEAD)
    {
        let (head, inner) = out.split_at_mut(HEAD);
        s.seal(class, pn, body, inner);
        head.copy_from_slice(&c.head(inner));
    }
}

/// 链路的发送出口。
pub struct Wire<'a> {
    pub tx: &'a mut Tx,
    pub session: &'a mut Session,
    pub routes: &'a [Option<Route>],
    pub circuits: &'a mut Circuits,
}
impl Outlet for Wire<'_> {
    #[inline]
    fn send(&mut self, path: u16, class: u8, pn: u64, body: &[u8]) {
        if let Some(Some(r)) = self.routes.get(path as usize) {
            transmit(self.tx, self.session, self.circuits, &r.via, class, pn, body);
        }
    }
    fn room(&self, path: u16) -> bool {
        match self.routes.get(path as usize) {
            Some(Some(r)) if r.via.circuit == 0 => self.tx.room(r.via.sock),
            Some(Some(r)) => self.circuits.get(r.via.circuit).is_some_and(|c| self.tx.room(c.sock)),
            _ => false,
        }
    }
}

/// 每轮最多截下这么多查询。
pub const QUERIES: usize = 64;

/// 链路向上的交付口。
pub struct Up<'a> {
    pub tun: Option<&'a mut Tun>,
    pub peer: PeerId,
    pub lpm: &'a Lpm<PeerId>,
    pub nets: &'a [Prefix],
    pub access: &'a Access,
    pub guard: &'a mut Guard,
    pub now: f64,
    pub load: &'a mut Load,
    pub data: &'a mut bool,
    /// 引擎不处理的控制帧，处理完这个包之后再看。
    pub ctl: &'a mut Vec<(u16, Buf)>,
    pub ether: Option<&'a Ether>,
    pub tap: bool,
    pub macs: &'a [Mac],
    pub groups: &'a [IpAddr],
    /// 截下来的 DNS 查询，由上层回答。
    pub queries: &'a mut Vec<(PeerId, Vec<u8>)>,
}
impl Up<'_> {
    /// 已经核对过的一个包，如果是请本机解析域名，就截下来。
    #[inline]
    fn query(&mut self, pkt: &[u8]) -> bool {
        let a = self.access;
        if !a.dns || !is_query(pkt) || !dst_of(pkt).is_some_and(|x| a.own.contains(&x)) {
            return false;
        }
        if a.exit == [false; 2] && !a.lent.iter().any(|l| l.1 == self.peer) {
            return false;
        }
        if self.queries.len() < QUERIES {
            self.queries.push((self.peer, pkt.to_vec()));
        }
        true
    }
    #[inline]
    fn check(&mut self, pkt: &[u8], here: bool) -> bool {
        self.guard.check(self.now, pkt, here, self.peer, self.lpm, self.nets, self.access)
    }
    fn frame(&mut self, frame: &[u8], window: Option<u16>) {
        let (Some(e), macs, groups) = (self.ether, self.macs, self.groups) else { return };
        let Some(mut f) = e.unpack(frame) else { return };
        // 发给别的 MAC 的帧由网桥转给它的主人，本机不会替它转发。
        let here = f[..6] == e.me();
        let ip = !matches!(l2::ip_of(&f), Some(p) if !self.check(p, here));
        if !ip || !l2::incoming(&f, |m| macs.contains(&m), |g| groups.contains(&g)) {
            return;
        }
        *self.data = true;
        if here && l2::ip_of(&f).is_some_and(|p| self.query(p)) {
            return;
        }
        if let Some(w) = window
            && l2::ip_of(&f).is_some()
        {
            ip::set_window(&mut f[14..], w);
        }
        if let Some(tun) = &mut self.tun {
            tun.write(&f);
        }
    }
}
impl Sink for Up<'_> {
    #[inline]
    fn deliver(&mut self, frame: &[u8], window: Option<u16>) {
        if frame.first() == Some(&wire::LOAD) {
            self.load.count += 1;
            self.load.bytes += frame.len() as u64;
            return;
        }
        if self.tap {
            return self.frame(frame, window);
        }
        // 对端桥接的设备发来的帧。本机没有二层，只取其中的 IP 包；带 VLAN 标签的不属于这个网络。
        let whole;
        let frame = match frame.first() {
            Some(&(wire::ETHERNET | wire::COMPRESSED)) => {
                let f = if frame[0] == wire::ETHERNET {
                    &frame[1..]
                } else {
                    whole = self.ether.and_then(|e| e.unpack(frame)).unwrap_or_default();
                    &whole[..]
                };
                match l2::ip_of(f) {
                    Some(p) if l2::head_len(f) == 14 => p,
                    _ => return,
                }
            }
            _ => frame,
        };
        if !self.check(frame, true) {
            return;
        }
        *self.data = true;
        if self.query(frame) {
            return;
        }
        let Some(tun) = &mut self.tun else { return };
        match window {
            Some(w) if frame.len() <= 1500 => {
                // 改的是副本：原包还要留给纠错解码用。
                let mut b = [0u8; 1500];
                let b = &mut b[..frame.len()];
                b.copy_from_slice(frame);
                ip::set_window(b, w);
                tun.write(b);
            }
            _ => tun.write(frame),
        }
    }
    fn control(&mut self, path: u16, body: &[u8]) {
        let mut b = Buf::new();
        b.extend_from_slice(body);
        self.ctl.push((path, b));
    }
}
