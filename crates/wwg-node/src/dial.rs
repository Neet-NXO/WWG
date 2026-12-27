//! 找到并维持通往对端的路径：握手发往哪里、验证新地址、打洞、增加承载、保活、中继电路。
use crate::chan::{Chan, Route, Sizer};
use crate::core::{Core, Note, Sock};
use crate::relay::{Circuit, best, relay};
use crate::table::{PeerId, Slot, Via};
use std::hash::{Hash, Hasher};
use std::net::SocketAddr;
use wwg_base::{Rng, is_public, now, rand_range, random_u64, unix_ms};
use wwg_carrier::{Kind, SockId};
use wwg_control::{Carrier, Endpoint};
use wwg_crypto::{Key, NodeId, PN_LIMIT, Piece, Target, kdf};
use wwg_link::PathConf;
use wwg_proto::nat::{Keepalive, Nat, Next, Punch};
use wwg_proto::pmtu::{self, Pmtu};
use wwg_proto::wire::{Control, PING_LEN, PING_PMTU, RelayOp};

/// 正在进行的一次拨号：同一个握手发往全部候选地址，谁先回来用谁。
pub struct Dial {
    pub number: u32,
    vias: Vec<Via>,
    /// 最近一轮的符号。新的候选地址出现时立即补发，不等下一轮。
    last: Vec<Piece>,
    last_at: f64,
    /// 为它打开的 TCP、TLS 连接。
    streams: Vec<SockId>,
    next: f64,
    stage: u8,
}

/// 正在验证的地址：发 PING，收到带同一令牌的 PONG 才算数。
pub struct Probe {
    pub via: Via,
    /// 套接字是专门为它打开的。
    pub own: bool,
    /// 第 i 次的令牌是 token + i。
    token: u64,
    sent: [f64; TRIES],
    tries: usize,
    next: f64,
    /// 已经请对方向这个套接字的外部地址打洞。
    asked: bool,
    /// 何时从这里收到过 PING、PONG 以外的包；0 为没有。
    moved: f64,
    /// 开始验证时，已经从这个时刻起没有对方的回音了；0 为没有这种情况。
    doubt: f64,
    /// 已经有过回音但慢得可疑，正在重测；这是目前测得最短的往返，还没有回音时为无穷大。
    rtt: f64,
}
const TRIES: usize = 6;
/// 打洞没有成功之后，至少歇这么久（秒）。
const REST: f64 = 60.0;
/// 保活包问几次都没有任何回音，就断定不通。
const ASKS: u32 = 3;

/// 令牌桶：对端最多能让本机向多少个新地址发探测。
pub struct Asked {
    left: f64,
    at: f64,
}
impl Default for Asked {
    fn default() -> Self {
        Asked { left: 512.0, at: 0.0 }
    }
}
impl Asked {
    fn take(&mut self, t: f64) -> bool {
        (self.left, self.at) = ((self.left + (t - self.at) * 64.0).min(512.0), t);
        let ok = self.left >= 1.0;
        self.left -= ok as u32 as f64;
        ok
    }
}

/// 增加承载的进度。
#[derive(Default)]
pub struct Extra {
    at: f64,
    /// 连续几批全都没有打通。
    fails: u32,
}

/// 线上看得见的等待时间都要加抖动，免得重发的间隔成为特征。
fn vary(x: f64) -> f64 {
    x * rand_range(0.75, 1.3)
}

/// 保活与掉线检查。
#[derive(Default)]
pub struct Alive {
    ka: Keepalive,
    /// 随机选好的静默时长。
    after: f64,
    /// 已发出、还没有回音的保活包：时刻、当时静默了多久、发了几次。
    wait: Option<(f64, f64, u32)>,
    /// 保活包再等多久没有回音就重发。
    gap: f64,
    /// 下次试探更好的承载。
    better: f64,
    better_gap: f64,
    /// 从何时起在等对方的回音，此后还没有收到任何包；0 为没有在等。
    pub asked: f64,
    /// 从何时起有包等着确认，此后没有得到任何确认；0 为没有。只有一个方向不通时，能收到包也没有用。
    unacked: f64,
    /// 最近一次得到确认的时刻。
    acked: f64,
    /// 中断是因为没有确认。
    mute: bool,
    /// 刚刚恢复，可靠流要立即补发。
    pub back: bool,
    /// 下次补发询问的时刻。
    nudge: f64,
    /// 从何时起判定为中断，0 为正常；以及抢救进行到第几步、下一步的时刻。
    pub down: f64,
    step: u32,
    next: f64,
}
impl Alive {
    /// 收到了对方的包。
    #[inline]
    pub fn heard(&mut self, t: f64) {
        self.asked = 0.0;
        if self.down != 0.0 && !self.mute {
            self.restored(t);
        }
    }
    /// 问过之后得到了回答，两个方向都通：没有得到确认的包只是丢了。大流停下时最后几个包恰好丢掉，就是这样。
    fn answered(&mut self, t: f64) {
        self.unacked = 0.0;
        if self.mute {
            self.restored(t);
        }
    }
    /// 从何时起没有回音；0 为没有这种情况。
    fn since(&self) -> f64 {
        match (self.asked, self.unacked) {
            (0.0, x) | (x, 0.0) => x,
            (a, b) => a.min(b),
        }
    }
    /// 没有回音多久了，秒。
    pub fn down_for(&self, t: f64) -> f64 {
        if self.down == 0.0 { 0.0 } else { t - self.down }
    }
    fn restored(&mut self, t: f64) {
        // 多半是换到了中继或 TCP。尽快再找直连。
        (self.down, self.mute, self.back, self.better, self.better_gap) = (0.0, false, true, t + 1.0, 0.0);
    }
}

/// 打洞。
pub struct Punching {
    p: Punch,
    pub socks: Vec<SockId>,
    next: f64,
}

/// 请反射端口看看这个套接字的外部地址。
pub(crate) struct Ask {
    token: u64,
    pub peer: PeerId,
    sock: SockId,
    to: SocketAddr,
    /// 为哪个对端增加承载；None 为判断本机的 NAT 类型。
    pub extra: Option<PeerId>,
    tries: u32,
    next: f64,
}

/// 流承载的混淆密钥，由接受方的身份决定。
pub fn stream_key(nok: &Key, acceptor: &NodeId) -> [u8; 32] {
    kdf(&nok.0, "stream", &[&acceptor.0])
}

fn canonical(a: SocketAddr) -> SocketAddr {
    SocketAddr::new(a.ip().to_canonical(), a.port())
}

impl Core {
    // ------------------------------------------------------------ 拨号

    /// 需要与对端建立（或更换）会话。已经在拨号时不起作用。
    pub fn dial(&mut self, t: f64, p: PeerId) {
        let Some(x) = self.t.get(p) else { return };
        if x.dial.is_some() || x.id == self.id.id() {
            return;
        }
        let rekey = x.chan.as_ref().is_some_and(|c| t - c.last_rx < 3.0);
        let mut target = Target::new(x.id, x.cipher);
        (target.nok, target.attach_key) = (x.door.clone(), x.attach);
        let mut vias = vec![];
        if let Some(c) = &x.chan {
            let s = c.link.stats();
            target.rtt = (s.srtt > 0.0).then_some(s.srtt);
            target.lossy = s.floor > 0.1;
            vias.extend(c.link.best().and_then(|i| c.routes.get(i as usize)?.as_ref()).map(|r| r.via));
        }
        let number = self.hs.start(t, unix_ms(), target, &self.t);
        let x = self.t.get_mut(p).expect("刚检查过");
        let stage = if rekey { 0 } else { 1 };
        x.dial = Some(Box::new(Dial { number, vias, last: vec![], last_at: 0.0, streams: vec![], next: t + 1.0, stage }));
        trace!("对端 {p} 开始握手，换钥 {rekey}");
        self.dialing.push((number, p));
        if !rekey {
            self.widen(t, p);
        }
        self.touch(p);
        self.pump_handshakes(t);
    }
    /// 换钥时先只走现在的路径；没有回音，或者还没有会话时，才用上全部办法。
    fn widen(&mut self, t: f64, p: PeerId) {
        let Some(x) = self.t.get(p) else { return };
        let mut vias: Vec<Via> = x.ends.iter().filter_map(|e| self.endpoint(e)).collect();
        vias.extend(x.chan.iter().flat_map(|c| c.iter()).filter(|r| !r.1.own).map(|r| r.1.via));
        vias.extend(x.circuits.iter().filter(|c| self.circuits.get(**c).is_some_and(|c| c.remote != 0)).map(|c| Via::relay(*c)));
        for v in vias {
            self.candidate(p, v);
        }
        for r in self.relays.clone() {
            self.open_circuit(t, r, p);
        }
        self.notes.push_back(Note::Seek { peer: p });
    }
    /// 控制面给出了对端的端点。
    pub fn set_ends(&mut self, t: f64, p: PeerId, ends: Vec<Endpoint>) {
        let vias: Vec<Via> = ends.iter().filter_map(|e| self.endpoint(e)).collect();
        let Some(x) = self.t.get_mut(p) else { return };
        x.ends = ends;
        if x.dial.is_some() {
            for v in vias {
                self.candidate(p, v);
            }
        } else if x.chan.is_some() {
            for v in vias {
                self.meet(t, p, v);
            }
        }
    }
    /// 握手多了一个候选地址，立即把最近一轮补发过去。
    fn candidate(&mut self, p: PeerId, via: Via) {
        let Some(d) = self.t.get_mut(p).and_then(|x| x.dial.as_mut()) else { return };
        if d.vias.contains(&via) || d.vias.len() >= 32 {
            return;
        }
        d.vias.push(via);
        for x in d.last.clone() {
            self.send_raw(&via, &x.seal());
        }
    }
    /// 发往全部候选地址。每个地址各加密一次，路径上的人就看不出它们是同一条消息。
    pub(crate) fn send_all(&mut self, number: u32, piece: Piece) {
        let Some(p) = self.dialing.iter().find(|d| d.0 == number).map(|d| d.1) else { return };
        let Some(d) = self.t.get_mut(p).and_then(|x| x.dial.as_mut()) else { return };
        let t = now();
        if t - d.last_at > 0.01 {
            d.last.clear();
        }
        d.last_at = t;
        d.last.push(piece.clone());
        for v in d.vias.clone() {
            self.send_raw(&v, &piece.seal());
        }
    }
    /// 拨号结束，返回还没有验证的候选地址。没有用上的连接由 `add_route` 之后的清理关闭。
    pub(crate) fn end_dial(&mut self, p: PeerId) -> Vec<Via> {
        self.dialing.retain(|d| d.1 != p);
        let Some(d) = self.t.get_mut(p).and_then(|x| x.dial.take()) else { return vec![] };
        d.vias
    }
    pub(crate) fn dial_failed(&mut self, t: f64, p: PeerId) {
        for v in self.end_dial(p) {
            if v.circuit == 0 && self.socks.get(&v.sock).is_some_and(|s| s.remote.is_some()) && !self.in_use(p, &v) {
                self.close_sock(v.sock);
            }
        }
        let Some(x) = self.t.get_mut(p) else { return };
        x.fails += 1;
        trace!("对端 {p} 握手失败，连续 {} 次", x.fails);
        if x.chan.as_ref().is_some_and(|c| t - c.last_rx > 60.0) {
            self.drop_chan(p);
        }
        let Some(x) = self.t.get_mut(p) else { return };
        if x.chan.is_none() {
            x.queue = vec![];
        }
        x.redial = t + (2f64.powi(x.fails.min(6) as i32) * rand_range(0.5, 1.0)).min(60.0);
        self.notes.push_back(Note::Failed { peer: p });
        self.touch(p);
    }
    /// 没有会话就去建立。
    pub fn dial_if_down(&mut self, t: f64, p: PeerId) {
        if self.t.get(p).is_some_and(|x| x.chan.is_none()) {
            self.dial(t, p);
        }
    }
    /// 它上次在这个地址，不久前还连着：主动握一次手。NAT 上的映射多半还在。
    pub fn call_back(&mut self, t: f64, p: PeerId, at: SocketAddr, kem: Box<wwg_crypto::kem::Public>) {
        let Some(x) = self.t.get_mut(p).filter(|x| x.chan.is_none() && x.dial.is_none()) else { return };
        x.kem.get_or_insert(kem);
        x.ends = vec![Endpoint { carrier: Carrier::Udp, addr: at }];
        self.dial(t, p);
    }
    /// 对端现在的 UDP 地址。经中继或 TCP 连着的没有。
    pub fn remote(&self, p: PeerId) -> Option<SocketAddr> {
        let c = self.t.get(p)?.chan.as_ref()?;
        let r = c.routes.get(c.link.best()? as usize)?.as_ref()?;
        (r.kind == Kind::Udp && r.via.circuit == 0).then_some(r.via.to)
    }
    /// 对方请求连接本机。接连没有连上时，不因为它又请求了就提前再试：端点是它自己报的，未必是它的地址。
    pub fn invited(&mut self, t: f64, p: PeerId) {
        if self.t.get(p).is_some_and(|x| x.fails == 0 || t >= x.redial) {
            self.dial_if_down(t, p);
        }
    }
    /// 本机的网络变了：旧的映射和时延都不再可信，立即为有往来的对端重新找路。会话仍然有效，不必重新握手。
    pub fn network_changed(&mut self, t: f64) {
        for x in self.t.peers.iter_mut().flatten() {
            (x.missed, x.redial) = (None, 0.0);
        }
        for p in self.t.iter().filter(|(_, x)| x.chan.is_some()).map(|x| x.0).collect::<Vec<_>>() {
            let Some(x) = self.t.get_mut(p) else { continue };
            let Some(c) = &mut x.chan else { continue };
            for i in c.iter().map(|r| r.0).collect::<Vec<_>>() {
                c.link.reset_path(t, i);
            }
            if x.keep {
                // 控制器和中继会认出新地址，多半已经通了，只确认一下。
                c.alive = Alive::default();
                self.poke(t, p);
            } else if t - c.last_data < 600.0 {
                c.alive = Alive { asked: t, down: t, ..Default::default() };
                c.chores = t;
                self.touch(p);
            }
        }
    }
    /// 本机的外部地址刚刚看清或者变了：之前没有打通、还在走中继的，过一会儿带上它再试。
    /// 控制器十秒内只为同一对节点通知一次，所以要等一等。
    pub fn nat_changed(&mut self, t: f64) {
        let mut list = vec![];
        for (p, x) in self.t.peers.iter_mut().enumerate() {
            let Some(x) = x else { continue };
            x.missed = None;
            if let Some(c) = &mut x.chan
                && t - c.last_data < 60.0
            {
                c.alive.better = c.alive.better.min(t + rand_range(10.5, 12.0));
                c.chores = t;
                list.push(p as PeerId);
            }
        }
        list.into_iter().for_each(|p| self.touch(p));
    }
    /// 换用另外一批中继：不在其中的，经过它的电路全部关闭。
    pub fn set_relays(&mut self, list: Vec<PeerId>) {
        let old: Vec<u32> = self.circuits.iter().filter(|c| !list.contains(&c.1.relay)).map(|c| c.0).collect();
        for i in old {
            self.drop_circuit(i);
        }
        self.relays = list;
        for r in self.relays.clone() {
            self.offer_relay(now(), r);
        }
    }
    /// 中继刚连上或刚选定：正在找路的对端开始时还用不上它，现在补上。
    fn offer_relay(&mut self, t: f64, relay: PeerId) {
        if !self.relays.contains(&relay) {
            return;
        }
        for p in self.dialing.iter().map(|d| d.1).collect::<Vec<_>>() {
            // 换钥先只走现在的路径，还没有用上全部办法。
            if self.t.get(p).and_then(|x| x.dial.as_ref()).is_some_and(|d| d.stage > 0) {
                self.open_circuit(t, relay, p);
            }
        }
    }
    /// 是否为别人转发。
    pub fn set_relay(&mut self, on: bool) {
        if on || !self.relay.on {
            self.relay.on = on;
            return;
        }
        let mut say = vec![];
        self.relay.stop(&mut self.t, |p, c| say.push((p, c)));
        self.say(say);
    }
    /// 系统时间忽然往前跳了 jump 秒，其中 slept 秒是休眠。休眠解释不了的，可能是刚从内存快照恢复，
    /// 别处还有一份同样的密钥在用：全部重新握手。只是休眠的，会话仍然有效；手机一天要睡几百次，不能每次都重来。
    pub fn jumped(&mut self, t: f64, jump: f64, slept: f64) {
        if jump - slept > 10.0 {
            for p in self.t.iter().filter(|x| x.1.chan.is_some()).map(|x| x.0).collect::<Vec<_>>() {
                self.drop_chan(p);
            }
            return;
        }
        // 单调时钟不计休眠，对端和中间的 NAT 却都过了这么久：密钥和往来的时刻都要算旧。
        // 该保活的因此马上保活，没有回音就找新的路；久未往来的就忘掉。
        for p in self.t.iter().map(|x| x.0).collect::<Vec<_>>() {
            let Some(c) = self.t.get_mut(p).and_then(|x| x.chan.as_mut()) else { continue };
            for at in [&mut c.rekey, &mut c.stale, &mut c.last_data, &mut c.last_rx, &mut c.last_out] {
                *at -= slept;
            }
            c.chores = t;
            self.touch(p);
        }
        // 醒来时常常已经换了网络。
        self.notes.push_back(Note::Doubt);
    }
    /// 确认到控制器或中继的路还通不通。要等到它回答：只收到它发来的包，不能说明本机的包也能送到。没有回音就开始抢救。
    fn poke(&mut self, t: f64, p: PeerId) {
        if let Some(c) = self.t.get_mut(p).and_then(|x| x.chan.as_mut())
            && c.alive.asked == 0.0
        {
            (c.alive.asked, c.alive.nudge, c.chores) = (t, t, t);
            if c.alive.unacked == 0.0 {
                c.alive.unacked = t;
            }
            self.touch(p);
        }
    }
    /// 所有路径都没有回音。会话还有效，只是要找一条新路：先试全部已知端点和中继，再试 TCP、TLS，最后才重新握手。
    fn rescue(&mut self, t: f64, p: PeerId, step: u32) {
        trace!("对端 {p} 没有回音，抢救第 {step} 步");
        match step {
            0 => {
                self.notes.push_back(Note::Seek { peer: p });
                let vias: Vec<Via> = self.t.get(p).map(|x| x.ends.iter().filter_map(|e| self.endpoint(e)).collect()).unwrap_or_default();
                for v in vias {
                    self.meet(t, p, v);
                }
                for r in self.relays.clone() {
                    if r != p {
                        self.poke(t, r);
                        self.open_circuit(t, r, p);
                    }
                }
                // 控制器和中继的地址是公开的，直接开 TCP 和 TLS，不等 UDP 试完。
                if self.t.get(p).is_some_and(|x| x.keep) {
                    self.open_streams(p);
                }
            }
            1 => self.open_streams(p),
            _ => self.dial(t, p),
        }
    }
    fn in_use(&self, p: PeerId, v: &Via) -> bool {
        self.t.get(p).and_then(|x| x.chan.as_ref()).is_some_and(|c| c.by_via.contains_key(v))
    }

    /// 没有会话时的定时事务，返回下次的时刻。
    pub(crate) fn poll_dial(&mut self, t: f64, p: PeerId) -> f64 {
        let Some(x) = self.t.get_mut(p) else { return f64::INFINITY };
        let mut wake = f64::INFINITY;
        let old: Vec<u32> = x.guests.iter().filter(|g| t >= g.until).map(|g| g.est.session.local).collect();
        x.guests.retain(|g| t < g.until);
        wake = x.guests.iter().map(|g| g.until).fold(wake, f64::min);
        for i in old {
            self.t.index.remove(&i);
        }
        let Some(x) = self.t.get_mut(p) else { return wake };
        if x.guests.is_empty() && x.stranger() {
            // 来握过手却没有证明身份的，不留下任何资料：对方每次都可以换一个编号。
            self.t.remove(p);
            return f64::INFINITY;
        }
        if x.keep && x.chan.is_none() && x.dial.is_none() {
            if t < x.redial {
                return wake.min(x.redial);
            }
            self.dial(t, p);
        }
        let Some(d) = self.t.get_mut(p).and_then(|x| x.dial.as_mut()) else { return wake };
        if t < d.next {
            return wake.min(d.next);
        }
        d.stage += 1;
        d.next = match d.stage {
            1 => t + 1.0,
            _ => f64::INFINITY,
        };
        let (stage, next) = (d.stage, d.next);
        match stage {
            1 => self.widen(t, p),
            // UDP 一直没有回音，多半是被封锁了。
            2 => self.open_streams(p),
            _ => {}
        }
        wake.min(next)
    }
    fn open_streams(&mut self, p: PeerId) {
        let Some(x) = self.t.get(p) else { return };
        let Some(key) = x.door.as_ref().or(self.noks.first()) else { return };
        let key = stream_key(key, &x.id);
        // 成员自报的内网地址只有在同一个网段里才有用。不加区分的话，它能让本机去连本机内网里的任何端口。
        // 控制器的地址来自加入码，中继的由管理员填写，不受限制。
        let near = |a: &Endpoint| x.keep || is_public(a.addr.ip()) || self.access.local.iter().any(|n| n.contains(a.addr.ip()));
        let list: Vec<(Kind, SocketAddr)> = x
            .ends
            .iter()
            .filter(|e| near(e))
            .filter_map(|e| match e.carrier {
                Carrier::Tcp => Some((Kind::Tcp, e.addr)),
                Carrier::Tls => Some((Kind::Tls, e.addr)),
                _ => None,
            })
            .take(6)
            .collect();
        for (kind, to) in list {
            if self.socks.values().any(|s| s.remote == Some(to) && s.kind == kind && !s.guest) {
                continue;
            }
            let name = self.hosts.get(&to).map_or("", |s| s);
            if let Ok(s) = self.net.connect(kind, to, &key, name) {
                self.socks.insert(s, Sock { kind, remote: Some(to), guest: false, owner: None, reflect: false });
                if let Some(d) = self.t.get_mut(p).and_then(|x| x.dial.as_mut()) {
                    d.streams.push(s);
                } else if let Some(c) = self.t.get_mut(p).and_then(|x| x.chan.as_mut()) {
                    c.streams.push(s);
                }
            }
        }
    }
    pub(crate) fn on_connected(&mut self, t: f64, sock: SockId) {
        let Some(to) = self.socks.get(&sock).and_then(|s| s.remote) else { return };
        trace!("流 {sock} 已连上 {to}");
        let via = Via::direct(sock, to);
        let dialing = self.t.iter().find(|(_, x)| x.dial.as_ref().is_some_and(|d| d.streams.contains(&sock))).map(|x| x.0);
        if let Some(p) = dialing {
            return self.candidate(p, via);
        }
        let chan = self.t.iter().find(|(_, x)| x.chan.as_ref().is_some_and(|c| c.streams.contains(&sock))).map(|x| x.0);
        match chan {
            Some(p) => self.probe(t, p, via, true),
            None => self.close_sock(sock),
        }
    }
    /// 套接字失效：移除经过它的路径。
    pub(crate) fn on_closed(&mut self, t: f64, sock: SockId) {
        let list: Vec<(PeerId, Option<u16>)> = self
            .t
            .iter()
            .filter_map(|(p, x)| {
                let c = x.chan.as_ref()?;
                let id = c.iter().find(|r| r.1.via.sock == sock && r.1.via.circuit == 0).map(|r| r.0);
                (id.is_some() || c.probes.iter().any(|x| x.via.sock == sock)).then_some((p, id))
            })
            .collect();
        for (p, id) in list {
            if let Some(c) = self.t.get_mut(p).and_then(|x| x.chan.as_mut()) {
                c.probes.retain(|x| x.via.sock != sock || x.via.circuit != 0);
            }
            if let Some(id) = id {
                self.drop_route(t, p, id);
            }
        }
        if let Some(i) = self.main.iter().position(|m| *m == Some(sock)) {
            // 常用的套接字坏了（例如网卡被移除），换一个。
            let any: SocketAddr = if i == 0 { ([0, 0, 0, 0], 0).into() } else { ([0u16; 8], 0).into() };
            self.main[i] = self.open_udp(any).ok();
        }
    }

    // ------------------------------------------------------------ 验证地址

    /// 听说或见到了对端的一个地址，还不是路径就去验证。
    pub(crate) fn meet(&mut self, t: f64, p: PeerId, via: Via) {
        if via.circuit == 0 && (self.socks.get(&via.sock).is_none_or(|s| s.reflect) || self.reflectors.iter().any(|r| r.1 == via.to)) {
            return; // 反射端口只用来看外部地址，不是路径
        }
        let own = via.circuit == 0 && self.socks.get(&via.sock).is_some_and(|s| s.remote.is_some());
        self.probe(t, p, via, own);
    }
    fn probe(&mut self, t: f64, p: PeerId, via: Via, own: bool) {
        let Some(c) = self.t.get_mut(p).and_then(|x| x.chan.as_mut()) else { return };
        if c.path(&via) != u16::MAX || c.probes.iter().any(|x| x.via == via) || c.probes.len() >= 512 {
            return;
        }
        trace!("对端 {p} 验证 {via}");
        // 已经比平常晚了，才算是因为没有回音而来试这条路；平时总有一些包还没轮到确认。
        let since = c.alive.since();
        let heard = c.iter().filter_map(|r| c.link.path_stats(r.0)).map(|s| s.proof).fold(0.0, f64::max);
        let doubt = if since != 0.0 && heard <= since && t - since > 0.3 * c.patience() { since } else { 0.0 };
        c.probes.push(Probe { via, own, token: random_u64(), sent: [0.0; TRIES], tries: 0, next: t, asked: false, moved: 0.0, doubt, rtt: f64::INFINITY });
        let i = c.probes.len() - 1;
        self.ping_probe(t, p, i);
    }
    /// 刚握完手的路径：让对方回一个 PING，证明它确实在那里。已经证明过的只发一次。
    pub(crate) fn prove(&mut self, t: f64, p: PeerId, via: Via) {
        let Some(c) = self.t.get_mut(p).and_then(|x| x.chan.as_mut()) else { return };
        let id = c.path(&via);
        if !c.link.on_trial(id) {
            return self.probe_again(t, p, via);
        }
        c.probes.retain(|x| x.via != via);
        c.probes.push(Probe {
            via,
            own: false,
            token: random_u64(),
            sent: [0.0; TRIES],
            tries: 0,
            next: t,
            asked: false,
            moved: 0.0,
            doubt: 0.0,
            rtt: f64::INFINITY,
        });
        let i = c.probes.len() - 1;
        self.ping_probe(t, p, i);
    }
    /// 数据从还没有验证的地址到达：对方的地址多半变了。
    pub(crate) fn moved(&mut self, t: f64, p: PeerId, via: Via) {
        self.meet(t, p, via);
        if let Some(c) = self.t.get_mut(p).and_then(|x| x.chan.as_mut())
            && let Some(x) = c.probes.iter_mut().find(|x| x.via == via && x.moved == 0.0)
        {
            x.moved = t;
        }
    }
    /// 已经是路径，再发一次 PING：测往返，或让对方启用新密钥。
    pub(crate) fn probe_again(&mut self, _t: f64, p: PeerId, via: Via) {
        self.send_to(p, &via, &Control::Ping { token: random_u64(), flags: 0, extra: 0 });
    }
    fn ping_probe(&mut self, t: f64, p: PeerId, i: usize) {
        let Some(c) = self.t.get_mut(p).and_then(|x| x.chan.as_mut()) else { return };
        let rtt = c.link.srtt();
        let Some(x) = c.probes.get_mut(i) else { return };
        let extra = x.own && self.socks.get(&x.via.sock).is_some_and(|s| s.kind == Kind::Udp);
        let (via, token) = (x.via, x.token.wrapping_add(x.tries as u64));
        x.sent[x.tries] = t;
        // 多开的一条与现有的走同一条路，往返是知道的，丢了可以早些重发。
        let wait = if extra { (1.3 * rtt).max(0.03) + 0.02 } else { 0.2f64.max(1.3 * rtt) };
        x.next = t + wait * 1.5f64.powi(x.tries as i32) * rand_range(0.8, 1.2);
        x.tries += 1;
        c.chores = c.chores.min(x.next);
        self.send_to(p, &via, &Control::Ping { token, flags: 0, extra: 0 });
    }
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn on_pong(&mut self, t: f64, p: PeerId, via: Via, token: u64, spent: f64, from: Option<SocketAddr>) {
        if let Some(i) = self.asks.iter().position(|a| a.token == token && a.peer == p) {
            let a = self.asks.swap_remove(i);
            let Some(at) = from.map(canonical) else { return };
            match a.extra {
                Some(q) => self.ask_punch(q, a.sock, at),
                None => self.notes.push_back(Note::Mapped { sock: a.sock, via: a.to, at }),
            }
            return;
        }
        let via_udp = self.socks.get(&via.sock).is_some_and(|s| s.kind == Kind::Udp);
        let Some(c) = self.t.get_mut(p).and_then(|x| x.chan.as_mut()) else { return };
        if let Some(test) = &mut c.test {
            test.on_pong(t, token, spent);
        }
        let id = c.path(&via);
        if let Some(i) = c.probes.iter().position(|x| x.via == via && token.wrapping_sub(x.token) < x.tries as u64) {
            let x = &mut c.probes[i];
            x.rtt = x.rtt.min((t - x.sent[token.wrapping_sub(x.token) as usize] - spent).max(1e-4));
            // 头一个来回常被解析邻居地址之类的事拖慢，而空闲的路径不会再测，一直当它是条慢路。比现有的慢得多就再测一两次。
            let now = c.link.best().and_then(|i| c.link.path_stats(i)).filter(|s| !s.dead);
            let slow = now.is_some_and(|s| x.rtt > 1.5 * s.srtt + 0.02);
            if slow && id == u16::MAX && x.moved + x.doubt == 0.0 && x.tries < 3 && !(x.own && via_udp) {
                return self.ping_probe(t, p, i);
            }
            let x = c.probes.swap_remove(i);
            // 新路通了，原来的却一直没有动静，就不能再用。两种情况：对方已经从这个新地址发来数据，
            // 而同一个套接字上原来的地址从那以后再没有动静，说明它的地址变了；或者正是因为没有回音才来试这条路。
            // 后一种情况还能收到包也没有用，可能只有本机发出去的方向不通，要看它最近一次得到回答的时刻。
            let old = |r: &(u16, &Route)| {
                let same = r.1.via.sock == via.sock && (r.1.via.circuit == 0) == (via.circuit == 0);
                (r.0, r.1.born.max(r.1.answered), if same && r.1.born < x.moved { x.moved } else { 0.0 })
            };
            for (id, answered, moved) in c.iter().map(|r| old(&r)).collect::<Vec<_>>() {
                if c.link.path_stats(id).is_some_and(|s| !s.dead && (s.last_rx < moved || s.proof.max(answered) < x.doubt)) {
                    trace!("对端 {p} 的路径 {id} 不通，改用 {via}");
                    c.link.suspect(t, id);
                    c.alive.back = true;
                }
            }
            c.extra.fails = 0;
            if c.alive.mute {
                c.alive.answered(t); // 其余的都已经停用，接下来只走这一条
            }
            if let Some(Some(r)) = c.routes.get_mut(id as usize) {
                r.answered = t;
                c.link.prove(id);
            }
            self.add_route(t, p, via, x.rtt, true);
            if let Some(r) = self.route_mut(p, &via) {
                (r.own, r.seen_as) = (x.own, from.map(canonical));
            }
            return;
        }
        if id == u16::MAX {
            // 打洞用的 PING 不逐个登记，有回音再认真验证。
            return self.meet(t, p, via);
        }
        let Some(Some(r)) = c.routes.get_mut(id as usize) else { return };
        r.answered = t;
        let moved = from.is_some_and(|f| r.seen_as.is_some_and(|s| s != canonical(f)));
        if let Some(f) = from {
            r.seen_as = Some(canonical(f));
        }
        if let Some(s) = &mut r.sizer
            && let Some(i) = s.sent.iter().position(|x| x.0 == token)
        {
            let size = s.sent.swap_remove(i).1;
            s.pmtu.on_ack(size);
            self.resize(t, p, id);
        }
        let Some(c) = self.t.get_mut(p).and_then(|x| x.chan.as_mut()) else { return };
        if let Some((_, idle, tries)) = c.alive.wait.take() {
            if moved || tries > 2 {
                c.alive.ka.expired(idle)
            } else {
                c.alive.ka.alive(idle)
            }
            c.alive.after = c.alive.ka.interval();
        }
        c.alive.answered(t);
    }
    fn route_mut(&mut self, p: PeerId, via: &Via) -> Option<&mut Route> {
        let c = self.t.get_mut(p)?.chan.as_mut()?;
        let id = c.path(via);
        c.routes.get_mut(id as usize)?.as_mut()
    }

    /// 地址已经验证，加入链路。
    pub(crate) fn add_route(&mut self, t: f64, p: PeerId, via: Via, rtt: f64, proven: bool) {
        let (kind, v6, through) = match self.circuits.get(via.circuit).filter(|_| via.circuit != 0) {
            Some(c) => (self.socks.get(&c.sock).map_or(Kind::Udp, |s| s.kind), c.to.is_ipv6(), c.relay + 1),
            None => (self.socks.get(&via.sock).map_or(Kind::Udp, |s| s.kind), via.to.is_ipv6(), 0),
        };
        let own = via.circuit == 0 && self.socks.get(&via.sock).is_some_and(|s| s.remote.is_some());
        let Some(c) = self.t.get_mut(p).and_then(|x| x.chan.as_mut()) else { return };
        c.probes.retain(|x| x.via != via);
        if c.path(&via) != u16::MAX {
            return;
        }
        let reliable = matches!(kind, Kind::Tcp | Kind::Tls);
        let mut h = crate::table::Fast::default();
        (kind, via.to.ip(), through).hash(&mut h);
        let group = h.finish() as u32;
        let same = c.iter().find(|r| r.1.group == group).map(|r| r.1.pmtu);
        let sizer = (same.is_none() && (!reliable || via.circuit != 0)).then(|| Box::new(Sizer { pmtu: Pmtu::new(t), sent: vec![] }));
        let r = Route { via, kind, own, group, pmtu: same.unwrap_or(pmtu::MAX as u16), born: t, answered: t, seen_as: None, sizer, v6 };
        let conf = PathConf {
            group,
            penalty: if via.circuit != 0 { 0.05 } else { 0.0 } + if reliable { 0.02 } else { 0.0 },
            relay: via.circuit != 0,
            reliable,
            mtu: r.mtu(),
            overhead: r.overhead(),
            rtt,
            // 能建立起 TCP 连接，或者经中继的电路，对方的地址就不是伪造的。
            proven: proven || reliable || via.circuit != 0,
        };
        let id = c.link.add_path(t, conf);
        trace!("对端 {p} 增加路径 {id}：{kind:?} {via}，往返 {:.1} ms", rtt * 1e3);
        c.set_path(id, r);
        c.chores = t;
        if via.circuit == 0
            && let Some(mut x) = c.punch.take_if(|_| !reliable)
        {
            // 打通了，其余的套接字用不着了。
            let keep = x.socks.iter().position(|s| *s == via.sock).map(|i| x.socks.swap_remove(i));
            if keep.is_some() {
                c.routes[id as usize].as_mut().expect("刚加入").own = true;
            }
            for s in std::mem::take(&mut x.socks) {
                self.close_sock(s);
            }
        }
        self.follow(p);
        self.offer_relay(t, p);
        self.touch(p);
    }
    pub(crate) fn drop_route(&mut self, t: f64, p: PeerId, id: u16) {
        let Some(c) = self.t.get_mut(p).and_then(|x| x.chan.as_mut()) else { return };
        let Some(mut r) = c.drop_path(id) else { return };
        trace!("对端 {p} 移除路径 {id}：{}", r.via);
        c.link.remove_path(t, id);
        // 由同组的下一条继续探测 MTU。
        if let Some(s) = r.sizer.take()
            && let Some(o) = c.routes.iter_mut().flatten().find(|o| o.group == r.group)
        {
            o.sizer = Some(s);
        }
        if r.own && r.via.circuit == 0 {
            self.close_sock(r.via.sock);
        }
        self.follow(p);
        self.touch(p);
    }
    /// 到中继的路径可能变了，让经过它的电路跟着换。
    fn follow(&mut self, relay: PeerId) {
        let Some(v) = self.t.get(relay).and_then(|x| x.chan.as_ref()).and_then(|c| best(c)) else { return };
        let Some((sock, again)) = self.circuits.moved(relay, v.sock, v.to) else { return };
        trace!("中继 {relay} 改走 {v}");
        if again {
            self.ask_by(0.0);
        }
        // 换了承载，电路上能放的内层长度也变了。
        let kind = |s: SockId| self.socks.get(&s).map_or(Kind::Udp, |s| s.kind);
        let same = (kind(sock), v.to.is_ipv6()) == (kind(v.sock), false);
        let kind = kind(v.sock);
        for (index, peer) in self.circuits.iter().filter(|c| c.1.relay == relay).map(|c| (c.0, c.1.peer)).collect::<Vec<_>>() {
            let Some(c) = self.t.get_mut(peer).and_then(|x| x.chan.as_mut()) else { continue };
            let id = c.path(&Via::relay(index));
            // 中断的多半就是到中继的这一段。
            c.link.retry(id);
            if !same && let Some(Some(r)) = c.routes.get_mut(id as usize) {
                (r.kind, r.v6) = (kind, v.to.is_ipv6());
                c.link.set_path_mtu(id, r.mtu());
            }
            self.touch(peer);
        }
    }

    // ------------------------------------------------------------ 定时事务

    /// 一条链路的杂事。有流量时每 0.1 秒一次，否则到需要时才来。
    pub(crate) fn chores(&mut self, t: f64, p: PeerId) {
        let nat = self.nat;
        let relayed = self.relays.contains(&p) || self.t.get(p).is_some_and(|x| x.keep);
        let Some(x) = self.t.get_mut(p) else { return };
        let Some(c) = x.chan.as_deref_mut() else { return };
        let active = t - c.last_data.max(c.last_out) < 2.0;
        let mut wake = if active { t + 0.1 } else { f64::INFINITY };

        let old: Vec<u32> = c.sessions.iter().filter(|s| t >= s.1).map(|s| s.0.local).collect();
        c.sessions.retain(|s| t < s.1);
        wake = c.sessions.iter().map(|s| s.1).fold(wake, f64::min);
        if active {
            c.replay.adjust(t);
        }

        // 验证中的地址
        let mut again = vec![];
        let mut dead = vec![];
        let mut ask = vec![];
        let mut slow = vec![];
        for (i, x) in c.probes.iter_mut().enumerate() {
            if t >= x.next && x.rtt.is_finite() {
                slow.push((x.via, x.rtt)); // 重测的没有回音，就用原来测得的
            } else if t >= x.next {
                if x.tries == TRIES { dead.push(i) } else { again.push(x.via) }
            }
            if x.own && !x.asked && x.tries >= 2 && t - x.sent[0] > 0.8 {
                x.asked = true;
                ask.push(x.via.sock);
            }
            wake = wake.min(x.next.max(t + 0.005));
        }
        let mut close: Vec<SockId> = vec![];
        let mut fake = vec![];
        for i in dead.into_iter().rev() {
            let x = c.probes.swap_remove(i);
            let id = c.path(&x.via);
            if c.link.on_trial(id) {
                fake.push(id); // 一直没能证明对方在那里
            }
            if x.own {
                close.push(x.via.sock);
                c.extra.fails += 1;
            }
        }

        // 失效和多余的路径
        let ids: Vec<(u16, bool)> = c.iter().map(|r| (r.0, r.1.own)).collect();
        let mut gone = c.link.spare_paths(t);
        gone.retain(|i| ids.iter().any(|x| x.0 == *i && x.1));
        gone.extend(fake);
        if ids.len() > 1 {
            for (i, _) in &ids {
                if let Some(s) = c.link.path_stats(*i)
                    && s.dead
                    && t - s.heard.max(s.last_rx) > 30.0
                    && gone.len() + 1 < ids.len()
                    && !gone.contains(i)
                {
                    gone.push(*i);
                }
            }
        }

        // 增加承载：连同正在验证的，补到链路想要的条数
        let mut open = vec![];
        let st = c.link.stats();
        // 刚失去回音的多半很快恢复，不必另开。
        let lately = |r: &(u16, &Route)| r.1.own && c.link.path_stats(r.0).is_some_and(|s| s.dead && t - s.died < 3.0);
        let pending = c.probes.iter().filter(|x| x.own).count() + c.iter().filter(lately).count();
        if active && st.want > st.ready + pending && t >= c.extra.at {
            let main: Vec<Via> = c.iter().filter(|r| !r.1.own && r.1.via.circuit == 0 && r.1.kind == Kind::Udp).map(|r| r.1.via).collect();
            if !main.is_empty() {
                let n = (st.want - st.ready - pending).min(64);
                open = (0..n).map(|i| main[(st.ready + pending + i) % main.len()]).collect();
            }
            let wait = if c.extra.fails >= 32 { 10.0 * (c.extra.fails / 32).min(6) as f64 } else { 0.05 };
            c.extra.at = t + wait;
        }

        // 路径 MTU。可靠流迟迟没有进展，或者大包接连丢失，都可能是它变小了
        let rtt = c.link.srtt();
        let mut sizes = vec![];
        // 上次来看时还没有要发的，就从现在算起：空闲时隔很久才来看一次。
        let at = c.stream.unacked();
        if at.is_none() || at != c.stuck.0 {
            c.stuck.1 = t;
        }
        c.stuck.0 = at;
        let stuck = t - c.stuck.1 > (3.0 * rtt).max(0.4);
        if stuck || t - c.stuck.2 > 5.0 {
            let hole = |id: u16| c.link.path_stats(id).is_some_and(|s| s.hole && !s.dead);
            let groups: Vec<u32> = c.iter().filter(|r| stuck || hole(r.0)).map(|r| r.1.group).collect();
            if !groups.is_empty() && t - c.stuck.2 > 5.0 {
                c.stuck.2 = t;
                trace!("对端 {p} 的大包可能过不去，重新探测路径 MTU");
                for r in c.routes.iter_mut().flatten().filter(|r| groups.contains(&r.group)) {
                    if let Some(s) = &mut r.sizer {
                        s.pmtu.verify(t);
                    }
                }
            }
        }
        for (id, r) in c.routes.iter_mut().enumerate() {
            let Some(r) = r else { continue };
            let Some(s) = &mut r.sizer else { continue };
            let late = 1.5 * rtt + 0.05;
            let pmtu = &mut s.pmtu;
            if !active && !pmtu.probing() {
                continue; // 定时重测留到有流量时，空闲的链路不为它发包
            }
            s.sent.retain(|x| {
                let keep = t - x.2 < late;
                if !keep {
                    pmtu.on_lost(x.1);
                }
                keep
            });
            while let Some(size) = s.pmtu.poll(t) {
                let token = random_u64();
                s.sent.push((token, size, t));
                sizes.push((id as u16, token, size));
            }
            wake = wake.min(s.pmtu.wake().max(t + 0.005));
            if !s.sent.is_empty() {
                wake = wake.min(t + 0.5 * late);
            }
        }

        // 换钥。没有流量的对端过十分钟就忘掉，不必换；控制器和中继一直连着，隔几个小时也要换
        let dial = active && t >= c.rekey || x.keep && t >= c.stale;
        if x.keep {
            wake = wake.min(c.stale.max(t + 1.0));
        }
        if dial && c.overdue == 0.0 {
            c.overdue = t;
        }
        // 试了一小时还换不成，或者包号快用完了：不再用这把密钥，从头握手。
        if c.overdue != 0.0 && t - c.overdue > 3600.0 || c.link.next_pn(0).max(c.link.next_pn(1)) > PN_LIMIT - (1 << 32) {
            trace!("对端 {p} 的密钥用得太久，重新握手");
            self.drop_chan(p);
            return self.dial(t, p);
        }
        // 保活：控制器和中继一直保持；其他对端只在最近有往来、并且中间有 NAT 时才维持映射
        let mut keep = vec![];
        let mapped = nat.kind != wwg_proto::nat::Kind::Open;
        let heard = c.iter().filter_map(|r| c.link.path_stats(r.0)).map(|s| s.proof).fold(0.0, f64::max);
        if relayed || (mapped && t - c.last_data < 180.0) {
            let a = &mut c.alive;
            if a.after == 0.0 {
                a.after = a.ka.interval();
            }
            match &mut a.wait {
                None if t - c.last_rx >= a.after => {
                    a.wait = Some((t, t - c.last_rx, 1));
                    a.gap = vary(1.0);
                    keep.push(());
                }
                Some((at, _, n)) if t - *at >= a.gap => {
                    // 还能收到包，却没有回答：多半是丢了，多问几次；一直没有，就是本机发不出去。
                    let hears = c.last_rx > *at;
                    if heard > *at {
                        a.wait = None; // 别的包得到了确认，说明还通
                    } else if *n < if hears { 2 * ASKS } else { ASKS } {
                        (*at, *n) = (t, *n + 1);
                        a.gap = vary(1.0);
                        keep.push(());
                    } else if a.down == 0.0 {
                        (a.asked, a.unacked, a.mute) = (t, t, hears);
                        (a.down, a.step, a.next) = (t, 0, t);
                    }
                }
                _ => {}
            }
            wake = wake.min(match a.wait {
                None => c.last_rx + a.after,
                Some((at, _, n)) if n >= ASKS && t - at >= a.gap => f64::INFINITY,
                Some((at, ..)) => at + a.gap,
            });
            wake = wake.max(t + 0.005);
        } else if t - c.last_data.max(c.last_rx).max(c.last_out) > 600.0 {
            // 久未往来：忘掉它，需要时再握手，约一个往返。
            return self.drop_chan(p);
        } else {
            wake = wake.min(t + 60.0);
        }
        // 掉线检查：发出了需要回应的包，却什么也没有收到；或者一直得不到确认
        let a = &mut c.alive;
        if heard > a.acked {
            (a.acked, a.unacked) = (heard, 0.0);
            if a.mute {
                a.restored(t);
            }
        }
        if a.unacked == 0.0 && st.inflight > 0.0 {
            // 这里隔一阵才看一次；刚刚还有确认的，从那一刻算起。
            a.unacked = if t - heard < 0.15 { heard } else { t };
        }
        if at.is_some() {
            wake = wake.min(t + 0.1);
        }
        let limit = c.patience();
        let a = &mut c.alive;
        let mut rescue = None;
        let (mut early, mut warm) = (false, false);
        let since = a.since();
        if since != 0.0 || a.down != 0.0 {
            if a.down == 0.0 && t - since >= limit {
                (a.down, a.step, a.next) = (t, 0, t);
                a.mute = a.asked == 0.0 || t - a.asked < limit;
            }
            if a.down == 0.0 {
                if t >= a.nudge {
                    a.nudge = (since + vary(limit / 3.0)).max(t + vary(0.03));
                    keep.push(());
                    // 顺便看看中继还通不通：两边一起查，要换到中继时就不用再等一遍。
                    early = t - since > limit / 4.0 && !relayed;
                    // 到控制器和中继的 TCP 先连上备用，断定 UDP 不通时就能立即换过去。
                    warm = t - since > limit / 2.0 && x.keep;
                    if t - since > limit / 3.0 {
                        a.nudge = t + vary(limit / 3.0);
                    }
                }
                wake = wake.min(a.nudge).min(since + limit);
            } else {
                if a.step == 0 {
                    c.link.cut(t);
                }
                // 一直找不到时逐渐放慢；对方多半已经关机。
                if t >= a.next && (a.step < 2 || active || x.keep) {
                    rescue = Some(a.step);
                    a.next = t + vary(match a.step {
                        0 => 0.3,
                        1 => 2.0,
                        n => 5.0 * 2f64.powi(n.min(6) as i32 - 2),
                    });
                    a.step += 1;
                }
                wake = wake.min(a.next.max(t + 0.005));
            }
        }
        // 现在只能走中继或 TCP：不时看看有没有更好的
        let poor =
            c.link.best().and_then(|i| c.routes.get(i as usize)?.as_ref()).is_some_and(|r| r.via.circuit != 0 || matches!(r.kind, Kind::Tcp | Kind::Tls));
        let mut better = false;
        if poor && (active || relayed) {
            wake = wake.min(c.alive.better.max(t + 0.1));
        }
        if poor && (active || relayed) && t >= c.alive.better {
            c.alive.better_gap = (c.alive.better_gap * 2.0).clamp(15.0, 600.0);
            c.alive.better = t + c.alive.better_gap * rand_range(0.8, 1.2);
            better = c.punch.is_none();
        }
        let shots = c.punch.as_ref().map(|x| x.next);
        if let Some(n) = shots {
            wake = wake.min(n);
        }
        if let Some(n) = crate::test::poll(t, c) {
            wake = wake.min(n);
        }
        if let Some(x) = c.test.take_if(|x| x.done) {
            self.notes.push_back(Note::Tested { peer: p, report: Box::new(x.report) });
        }
        c.chores = wake;

        for i in old {
            self.t.index.remove(&i);
        }
        for s in close {
            self.close_sock(s);
        }
        for (v, rtt) in slow {
            self.add_route(t, p, v, rtt, true);
        }
        for v in again {
            if let Some(i) = self.t.get(p).and_then(|x| x.chan.as_ref()?.probes.iter().position(|x| x.via == v)) {
                self.ping_probe(t, p, i);
            }
        }
        for s in ask {
            self.learn(t, p, s);
        }
        for id in gone {
            self.drop_route(t, p, id);
        }
        for m in open {
            self.open_extra(t, p, m);
        }
        for (id, token, size) in sizes {
            self.send_size(p, id, token, size);
            self.resize(t, p, id);
        }
        if !keep.is_empty()
            && let Some(v) = self.t.get(p).and_then(|x| best_any(x.chan.as_ref()?))
        {
            self.probe_again(t, p, v);
        }
        if shots.is_some_and(|n| t >= n) {
            self.shoot(t, p);
        }
        if better {
            self.notes.push_back(Note::Seek { peer: p });
            let vias: Vec<Via> = self.t.get(p).map(|x| x.ends.iter().filter_map(|e| self.endpoint(e)).collect()).unwrap_or_default();
            for v in vias {
                self.meet(t, p, v);
            }
        }
        if early {
            self.notes.push_back(Note::Doubt);
            for r in self.relays.clone() {
                self.poke(t, r);
            }
        }
        if warm {
            self.open_streams(p);
        }
        if let Some(n) = rescue {
            self.rescue(t, p, n);
        }
        if dial {
            self.dial(t, p);
        }
    }
    /// 用新的套接字向同一个端点再开一条。
    fn open_extra(&mut self, t: f64, p: PeerId, main: Via) {
        let mut at = self.net.local(main.sock).unwrap_or(main.to);
        at.set_port(0);
        if at.is_ipv6() != main.to.is_ipv6() {
            return;
        }
        match self.open_udp(at) {
            Ok(s) => self.probe(t, p, Via::direct(s, main.to), true),
            Err(_) => {
                if let Some(c) = self.t.get_mut(p).and_then(|x| x.chan.as_mut()) {
                    c.extra.at = t + 10.0;
                }
            }
        }
    }
    fn send_size(&mut self, p: PeerId, id: u16, token: u64, size: usize) {
        let Some(c) = self.t.get(p).and_then(|x| x.chan.as_ref()) else { return };
        let Some(Some(r)) = c.routes.get(id as usize) else { return };
        let via = r.via;
        let Some(extra) = size.checked_sub(r.frame() + PING_LEN) else { return };
        self.send_to(p, &via, &Control::Ping { token, flags: PING_PMTU, extra: extra as u16 });
        // 单独交给内核。与别的包合成一个大包时，经过虚拟网桥会因为其中有一段过大而整个丢弃，小包也就跟着丢了。
        self.net.tx.flush();
    }
    /// 路径 MTU 有了结论：同组的都改。
    fn resize(&mut self, t: f64, p: PeerId, id: u16) {
        let Some(c) = self.t.get_mut(p).and_then(|x| x.chan.as_deref_mut()) else { return };
        let Some(Some(r)) = c.routes.get(id as usize) else { return };
        let (Some(s), group) = (&r.sizer, r.group) else { return };
        let mtu = s.pmtu.mtu() as u16;
        c.chores = c.chores.min(s.pmtu.wake().max(t));
        if mtu == r.pmtu {
            return;
        }
        trace!("对端 {p} 的路径 MTU 由 {} 变为 {mtu}", r.pmtu);
        c.flow = 0.0;
        for (i, r) in c.routes.iter_mut().enumerate() {
            if let Some(r) = r
                && r.group == group
            {
                r.pmtu = mtu;
                c.link.set_path_mtu(i as u16, r.mtu());
            }
        }
    }
    /// 系统拒绝发送：本机网卡的 MTU 更小。
    pub(crate) fn on_too_big(&mut self, t: f64, via: Via, len: usize) {
        let size = len + if via.to.is_ipv6() { 48 } else { 28 };
        let hit: Vec<(PeerId, u16)> = self
            .t
            .iter()
            .filter_map(|(p, x)| {
                let c = x.chan.as_ref()?;
                let g = c.iter().find(|r| r.1.via == via)?.1.group;
                Some((p, c.iter().find(|r| r.1.group == g && r.1.sizer.is_some())?.0))
            })
            .collect();
        for (p, id) in hit {
            if let Some(Some(r)) = self.t.get_mut(p).and_then(|x| x.chan.as_mut()).and_then(|c| c.routes.get_mut(id as usize))
                && let Some(s) = &mut r.sizer
            {
                s.pmtu.on_emsgsize(size);
            }
            self.resize(t, p, id);
        }
    }

    // ------------------------------------------------------------ 外部地址与打洞

    /// 新开的套接字没有打通，多半是对方的 NAT 或防火墙不认识它的来源：把它的外部地址告诉对方。
    fn learn(&mut self, t: f64, p: PeerId, sock: SockId) {
        // 不少 NAT 会保留端口，先按这个猜测试一次。
        let port = self.net.local(sock).map_or(0, |a| a.port());
        let seen = self.t.get(p).and_then(|x| x.chan.as_ref()).and_then(|c| c.iter().find_map(|r| r.1.seen_as));
        if let Some(a) = seen {
            self.ask_punch(p, sock, SocketAddr::new(a.ip(), port));
        }
        let v6 = self.net.local(sock).is_some_and(|a| a.is_ipv6());
        if let Some((peer, to)) = self.reflectors.iter().find(|r| r.1.is_ipv6() == v6).copied()
            && peer != p
        {
            self.reflect(t, peer, sock, to, Some(p));
        }
    }
    /// 对端从哪里看到本机：与它的各条直连的 UDP 路径得到的外部地址。
    pub fn seen_from(&self, p: PeerId) -> Vec<wwg_proto::nat::Seen> {
        let Some(c) = self.t.get(p).and_then(|x| x.chan.as_ref()) else { return vec![] };
        let one = |r: &crate::chan::Route| {
            let main = r.via.circuit == 0 && self.main.contains(&Some(r.via.sock));
            let local = SocketAddr::new(self.net.source(r.via.to).filter(|_| main)?, self.net.local(r.via.sock)?.port());
            Some(wwg_proto::nat::Seen { local, via: r.via.to, mapped: r.seen_as? })
        };
        c.iter().filter_map(|r| one(r.1)).collect()
    }
    /// 从 sock 问一个反射端口，结果是 `Note::Mapped`。
    pub fn reflect(&mut self, t: f64, peer: PeerId, sock: SockId, to: SocketAddr, extra: Option<PeerId>) {
        self.asks.push(Ask { token: random_u64(), peer, sock, to, extra, tries: 0, next: t });
        self.ask_by(t);
    }
    pub(crate) fn poll_asks(&mut self, t: f64) -> f64 {
        let mut list = std::mem::take(&mut self.asks);
        list.retain(|a| a.tries < 4 || t < a.next);
        self.poll_circuits(t);
        for a in &mut list {
            if t >= a.next {
                a.tries += 1;
                a.next = t + vary(0.4 * 1.5f64.powi(a.tries as i32));
                let (peer, via, token) = (a.peer, Via::direct(a.sock, a.to), a.token);
                self.send_to(peer, &via, &Control::Ping { token, flags: 0, extra: 0 });
            }
        }
        self.asks = list;
        let circuits = self.circuits.iter().filter(|c| c.1.remote == 0).map(|c| c.1.next);
        let sweep = self.relay.on.then_some(t + 30.0);
        self.asks.iter().map(|a| a.next).chain(circuits).chain(sweep).fold(f64::INFINITY, f64::min)
    }
    fn ask_punch(&mut self, p: PeerId, sock: SockId, at: SocketAddr) {
        let waiting = self.t.get(p).and_then(|x| x.chan.as_ref()).is_some_and(|c| c.probes.iter().any(|x| x.via.sock == sock));
        if waiting && at.port() != 0 {
            self.control(p, &Control::Paths { flags: 0, want: 0, ends: vec![at] });
        }
    }
    /// 对端请我们向这些地址打洞。只认证明过的地址，它自报的端点不算，数量也有限，免得被用来攻击别人。
    pub(crate) fn on_paths(&mut self, t: f64, p: PeerId, ends: &[SocketAddr]) {
        for e in ends.iter().take(64).map(|e| canonical(*e)) {
            let Some(c) = self.t.get_mut(p).and_then(|x| x.chan.as_mut()) else { return };
            let known = c.iter().any(|(i, r)| r.via.circuit == 0 && r.via.to.ip().to_canonical() == e.ip() && !c.link.on_trial(i));
            if known
                && c.asked.take(t)
                && let Some(v) = self.direct(e)
            {
                self.probe(t, p, v, false);
            }
        }
    }
    /// 得知了对方的 NAT 情况，双方同时开始打洞。还没有会话时，先记下，会话经中继建立之后立即开始。
    pub fn set_far(&mut self, t: f64, p: PeerId, nat: Nat) {
        if let Some(x) = self.t.get_mut(p) {
            x.far = Some((nat, t));
            self.punch(t, p);
        }
    }
    /// 控制器说对端离线或上线了。
    pub fn set_away(&mut self, p: PeerId, away: bool) {
        let Some(x) = self.t.get_mut(p) else { return };
        let was = std::mem::replace(&mut x.away, away);
        if was && !away {
            (x.redial, x.lost) = (0.0, false); // 之前没有连上的不算
            if let Some(c) = &mut x.chan {
                (c.alive.better, c.alive.better_gap) = (0.0, 0.0);
            }
        }
        // 对方不在，打洞的包没有人收。
        if away && let Some(x) = x.chan.as_mut().and_then(|c| c.punch.take()) {
            x.socks.into_iter().for_each(|s| self.close_sock(s));
        }
    }
    pub(crate) fn punch(&mut self, t: f64, p: PeerId) {
        let Some(x) = self.t.get(p).filter(|x| !x.away) else { return };
        let Some((nat, _)) = x.far.filter(|f| t - f.1 < 30.0) else { return };
        let ends: Vec<SocketAddr> = x.ends.iter().filter(|e| e.carrier == Carrier::Udp).map(|e| e.addr).collect();
        // 刚刚没有打通。对方的情况没有变，就等到下次该试的时候；变了也要歇一会儿：
        // 这些都是对方自己报的，不能任它让本机反复向某个地址发几千个包。
        if x.missed.is_some_and(|m| t < if m.0 == nat { m.2 } else { m.1 + REST }) {
            return;
        }
        let known = x.far.map(|f| f.0) == x.tried;
        let me = self.nat;
        let mobile = self.mobile;
        let Some(x) = self.t.get_mut(p) else { return };
        let Some(c) = x.chan.as_mut() else { return };
        let direct = c.iter().any(|(i, r)| r.via.circuit == 0 && r.kind == Kind::Udp && c.link.path_stats(i).is_some_and(|s| !s.dead));
        // 正在打，对方又报来了新的情况：几乎没有花什么代价的，按新的重来。
        if direct || c.punch.as_ref().is_some_and(|x| known || !x.p.plain()) {
            return;
        }
        x.tried = Some(nat);
        c.punch = Some(Box::new(Punching { p: Punch::new(t, &me, &nat, &ends, mobile, Rng(random_u64())), socks: vec![], next: t }));
        self.shoot(t, p);
    }
    fn shoot(&mut self, t: f64, p: PeerId) {
        for _ in 0..64 {
            let Some(x) = self.t.get_mut(p).and_then(|x| x.chan.as_mut()?.punch.as_mut()) else { return };
            match x.p.poll(t) {
                Next::Shot(s) => {
                    let sock = match s.socket {
                        0 => self.main[s.to.is_ipv6() as usize],
                        k => match x.socks.get(k as usize - 1) {
                            Some(s) => Some(*s),
                            None => {
                                let any: SocketAddr = if s.to.is_ipv6() { ([0u16; 8], 0).into() } else { ([0, 0, 0, 0], 0).into() };
                                let new = self.open_udp(any).ok();
                                if let Some(x) = self.t.get_mut(p).and_then(|x| x.chan.as_mut()?.punch.as_mut()) {
                                    x.socks.extend(new);
                                }
                                new
                            }
                        },
                    };
                    if let Some(sock) = sock {
                        self.send_to(p, &Via::direct(sock, s.to), &Control::Ping { token: random_u64(), flags: 0, extra: 0 });
                    }
                }
                Next::Wait(at) => {
                    x.next = at;
                    let c = self.t.get_mut(p).and_then(|x| x.chan.as_mut()).expect("刚检查过");
                    c.chores = c.chores.min(at);
                    return;
                }
                Next::Failed(at) => {
                    let (socks, plain) = (std::mem::take(&mut x.socks), x.p.plain());
                    if let Some(x) = self.t.get_mut(p) {
                        // 没有试探过端口的，情况一变就可以再试。
                        x.missed = x.far.map(|f| (f.0, if plain { t - REST } else { t }, at));
                    }
                    let c = self.t.get_mut(p).and_then(|x| x.chan.as_mut()).expect("刚检查过");
                    c.punch = None;
                    c.alive.better = at;
                    for s in socks {
                        self.close_sock(s);
                    }
                    return;
                }
            }
        }
    }

    // ------------------------------------------------------------ 中继电路

    /// 经 relay 开一条到 p 的电路。已经有了就不动。
    pub fn open_circuit(&mut self, t: f64, relay_id: PeerId, p: PeerId) {
        if relay_id == p || self.t.get(relay_id).is_none_or(|x| x.chan.is_none()) || self.circuits.find(relay_id, p).is_some() {
            return;
        }
        let Some(nok) = self.noks.first() else { return };
        let Some(r) = self.t.get(relay_id) else { return };
        let hs = &self.hs;
        let index = self.t.new_index(|i| hs.index_used(i));
        let c = Circuit::new(relay_id, p, &r.id, r.cipher, nok);
        self.circuits.insert(index, c);
        self.t.index.insert(index, Slot::Circuit);
        if let Some(x) = self.t.get_mut(p) {
            x.circuits.push(index);
        }
        self.follow(relay_id);
        self.request_circuit(t, index);
    }
    fn request_circuit(&mut self, t: f64, index: u32) {
        let Some(c) = self.circuits.any_mut(index) else { return };
        c.tries += 1;
        c.next = t + vary(0.5 * 1.5f64.powi(c.tries as i32));
        let (r, p, next) = (c.relay, c.peer, c.next);
        self.ask_by(next);
        trace!("向中继 {r} 请求到 {p} 的电路 {index}");
        let Some(node) = self.t.get(p).map(|x| x.id) else { return };
        self.control(r, &relay(RelayOp::Request, index, node));
    }
    pub(crate) fn drop_circuit(&mut self, index: u32) {
        let Some(c) = self.circuits.remove(index) else { return };
        self.t.index.remove(&index);
        if c.remote != 0
            && let Some(node) = self.t.get(c.peer).map(|x| x.id)
        {
            self.control(c.relay, &relay(RelayOp::Close, c.remote, node));
        }
        let Some(x) = self.t.get_mut(c.peer) else { return };
        x.circuits.retain(|i| *i != index);
        let via = Via::relay(index);
        if let Some(ch) = &mut x.chan {
            ch.probes.retain(|x| x.via != via);
            let id = ch.path(&via);
            if id != u16::MAX {
                self.drop_route(now(), c.peer, id);
            }
        }
    }
    pub(crate) fn on_relay(&mut self, t: f64, from: PeerId, op: RelayOp, circuit: u32, node: NodeId) {
        if op == RelayOp::Request || (op == RelayOp::Close && self.relay.on && self.t.index.get(&circuit) == Some(&Slot::Half)) {
            let mut say = vec![];
            let hs = &self.hs;
            self.relay.on_request(t, from, op, circuit, node, &mut self.t, |i| hs.index_used(i), |p, c| say.push((p, c)));
            return self.say(say);
        }
        // 以下是中继对本机说的，只听自己选定的中继。
        let Some(p) = self.t.find(&node) else { return };
        if !self.relays.contains(&from) {
            return;
        }
        let index = self.circuits.find(from, p);
        trace!("中继 {from} 答复：到 {p} 的电路 {index:?} {op:?}");
        match (op, index) {
            (RelayOp::Opened, Some(i)) => {
                let Some(c) = self.circuits.any_mut(i) else { return };
                (c.remote, c.tries) = (circuit, 0);
                self.follow(from);
                self.candidate(p, Via::relay(i));
                self.meet(t, p, Via::relay(i));
            }
            // 对方要通过中继找我们。
            (RelayOp::Incoming, None) => self.open_circuit(t, from, p),
            (RelayOp::Incoming, Some(i)) => self.request_circuit(t, i),
            // 对方还没有连上这个中继。还在找路的话留着它，隔一阵再请求。
            (RelayOp::Refused, Some(i)) if self.circuits.get(i).is_some_and(|c| c.remote == 0) && self.t.get(p).is_some_and(|x| x.dial.is_some()) => {}
            (RelayOp::Refused | RelayOp::Close, Some(i)) => {
                if let Some(c) = self.circuits.any_mut(i) {
                    c.remote = 0;
                }
                self.drop_circuit(i);
            }
            _ => {}
        }
    }
    /// 还没有开通的电路要重新请求。
    fn poll_circuits(&mut self, t: f64) {
        let list: Vec<(u32, bool)> = self.circuits.iter().filter(|c| c.1.remote == 0 && t >= c.1.next).map(|c| (c.0, c.1.tries >= 6)).collect();
        for (i, give_up) in list {
            if give_up { self.drop_circuit(i) } else { self.request_circuit(t, i) }
        }
        self.relay.sweep(t, &mut self.t);
    }
}

/// 时延最低的路径，直连或中继都行。
fn best_any(c: &Chan) -> Option<Via> {
    let id = c.link.best().or_else(|| c.iter().next().map(|r| r.0))?;
    c.routes.get(id as usize)?.as_ref().map(|r| r.via)
}
