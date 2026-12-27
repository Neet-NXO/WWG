//! 节点的核心：事件循环，以及从收到一个包到交付、从网卡读到一个包到发出的全过程。
//! 不知道成员从哪里来：上层（客户端、控制器、中继、测速）往 `t` 里登记对端，从 `notes` 里取通知。
use crate::chan::{Chan, QUERIES, SEAL, Up, Wire, transmit};
use crate::dial::Ask;
use crate::guard::{Access, dst_of};
use crate::relay::{Circuits, Relay};
use crate::table::{DESK, FastMap, Guest, NOWHERE, PeerId, Slot, Table, Via};
use std::cell::RefCell;
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;
use std::sync::Arc;
use wwg_base::{Buf, is_public, now, random_u64, unix_ms};
use wwg_carrier::{Kind, Net, NetEvent, NetOpts, Pkt, SockId};
use wwg_control::{Endpoint, Lpm};
use wwg_crypto::{Cipher, Event, HEAD, Handshaker, Header, Identity, Key, NetworkId, NodeId, To, UNCONFIRMED_LIFE, kem};
use wwg_link::{Env, Link, Tuning};
use wwg_proto::ip::{self, Refusal};
use wwg_proto::l2::{self, Ether, Mac, Verdict};
use wwg_proto::wire::{self, Control};
use wwg_tun::Tun;

/// 有事可做时，两轮之间至少间隔这么久，攒一批再处理：系统调用和唤醒按比例减少。
/// 空闲后来的第一个包不受影响。
const NAP: f64 = 0.0005;
/// 晚了这么久才醒，就不值得歇。
const LATE: f64 = 0.0007;
/// 没有会话时，每个对端最多暂存这么多个包。
const WAITING: usize = 64;
/// 换钥之后，旧密钥再保留这么久，用来接收路上的包。
const OLD_KEY: f64 = 10.0;
/// 每个对端最多留多少个尚未确认的会话。
const GUESTS: usize = 16;
/// 名单以外、还没有证明身份的来客最多留多少个。
const STRANGERS: usize = if wwg_base::SMALL { 64 } else { 1024 };
/// 别人连进来的流，只有握手消息、还没有会话的包时，最多留这么久（秒）。
const HANDSHAKE: f64 = 35.0;
/// 每个对端最多留几条连进来的流。
const INBOUND: usize = 8;

/// 给上层的通知。
#[derive(Debug)]
pub enum Note {
    /// 建立了新的链路，可靠流从头开始。key 是握手所用的 NOK 或加入密钥，kem 是对端证明持有的公钥。只换密钥时没有通知。
    Up { peer: PeerId, h2: [u8; 32], key: Key, kem: Box<kem::Public> },
    /// 链路没有了。
    Down { peer: PeerId },
    /// 可靠流上的一条消息。
    Message { peer: PeerId, data: Vec<u8> },
    /// 想连接它，请提供端点。
    Seek { peer: PeerId },
    /// 有一阵没有回音，可能是本机换了网络，应当查看本机地址。
    Doubt,
    /// 对端的 lost 变了。
    Lost { peer: PeerId },
    /// 这一次没有连上。
    Failed { peer: PeerId },
    /// 反射端口看到的本机地址。
    Mapped { sock: SockId, via: SocketAddr, at: SocketAddr },
    /// 对端发来的统计。
    Stats { peer: PeerId, json: Vec<u8> },
    /// 一次测试结束。
    Tested { peer: PeerId, report: Box<crate::test::Report> },
}

/// 套接字的用途。
#[derive(Clone, Copy, Debug)]
pub struct Sock {
    pub kind: Kind,
    /// 流承载的对端。
    pub remote: Option<SocketAddr>,
    /// 别人连进来的，还没有收到会话的包。
    pub guest: bool,
    /// 别人连进来的，是谁、何时得到确认。
    pub owner: Option<(PeerId, f64)>,
    /// 反射端口：只回答 PING，不当作路径。
    pub reflect: bool,
}
/// 替本机解析域名：系统把查询发到地址 at，它不属于任何成员，进了虚拟网卡就被截下。
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Desk {
    pub at: IpAddr,
    /// 本机的隧道地址，在它的 port 端口上接受 TCP 查询；没有开成时 port 为 0。
    pub own: IpAddr,
    pub port: u16,
}
/// at 在二层模式下的 MAC。
const DESK_MAC: Mac = [2, b'w', b'w', b'g', 0, 53];
impl Desk {
    /// 发往 at 的一个 IP 包。UDP 查询交给上层，返回 false；TCP 的要折回去，返回 true。
    fn take(&self, pkt: &[u8], asked: &mut Vec<Vec<u8>>) -> Option<bool> {
        let i = ip::parse(pkt).filter(|i| !i.frag)?;
        let (from, to) = i.ports(pkt)?;
        match i.proto {
            ip::UDP if to == PORT => {
                if asked.len() < QUERIES {
                    asked.push(pkt[..i.len].to_vec());
                }
                Some(false)
            }
            ip::TCP if self.port != 0 && i.src == self.own && (to == PORT || from == self.port) => Some(true),
            _ => None,
        }
    }
    /// 系统与 at 的 53 端口之间的连接，折回去成为 at 与本程序监听的端口之间的；反过来也一样。
    fn turn(&self, pkt: &mut [u8]) -> bool {
        ip::bounce(pkt, |from, to| if from == self.port { (PORT, to) } else { (from, self.port) })
    }
}
const PORT: u16 = 53;
/// 对端这么久没有回音，就当作断了。换一台转发会中断经它的连接，所以比换路径慢得多。
const GIVE_UP: f64 = 2.0;
/// 空闲时留在缓冲池里的内存。
const KEEP: usize = 8 << 20;

pub struct Core {
    pub id: Arc<Identity>,
    pub cipher: Cipher,
    pub net: Net,
    pub tun: Option<Tun>,
    pub hs: Handshaker<Via>,
    pub t: Table,
    /// 目的地址由哪个对端负责；同一网段有几个时，排在前面的优先。
    pub lpm: Lpm<PeerId>,
    /// 别的成员可以经本机到达哪里。
    pub access: Access,
    pub circuits: Circuits,
    pub relay: Relay,
    /// 可以请来转发的对端。
    pub relays: Vec<PeerId>,
    /// 用域名连控制器时，各地址对应的域名，用作 TLS 的 SNI。
    pub hosts: HashMap<SocketAddr, String>,
    /// 可以用来看本机外部地址的反射端口。
    pub reflectors: Vec<(PeerId, SocketAddr)>,
    pub tuning: Rc<Tuning>,
    /// 平常使用的 UDP 套接字：IPv4、IPv6。
    pub main: [Option<SockId>; 2],
    pub socks: FastMap<SockId, Sock>,
    pub notes: VecDeque<Note>,
    pub noks: Vec<Key>,
    /// TAP 模式：本机的虚拟 MAC、开启的组播地址。
    pub tap: Option<Mac>,
    pub groups: Vec<IpAddr>,
    /// 请本机解析域名的包，和发来它的对端。
    pub queries: Vec<(PeerId, Vec<u8>)>,
    /// 替本机自己解析域名的地方，和截下来的查询。
    pub desk: Option<Desk>,
    pub asked: Vec<Vec<u8>>,
    /// 手机：少开套接字。
    pub mobile: bool,
    /// 本机的 NAT 情况，由上层判断。
    pub nat: wwg_proto::nat::Nat,
    /// 解不开的包数。
    pub stray: u64,
    /// 上层已经应用到成员表的哪一版。
    pub version: u64,
    strangers: VecDeque<(PeerId, NodeId)>,
    pub(crate) asks: Vec<Ask>,
    pub(crate) dialing: Vec<(u32, PeerId)>,
    rx: Vec<Pkt>,
    ctl: Vec<(u16, Buf)>,
    back: Vec<Buf>,
    /// 在这之前不歇，以及上次为此等了多久。
    awake: f64,
    lazy: f64,
    touched: Vec<PeerId>,
    heap: BinaryHeap<Reverse<(u64, PeerId)>>,
    hs_wake: f64,
    ask_wake: f64,
    seen: f64,
    slept: f64,
    /// 上次把空闲的缓冲还给系统的时刻。
    trimmed: f64,
    /// 系统时间与单调时钟之差，秒。
    drift: f64,
    /// 当时一共休眠了多久。
    asleep: f64,
    mark: f64,
    pub busy: f64,
}

impl Core {
    pub fn new(id: Arc<Identity>, network: NetworkId, cipher: Cipher, net: NetOpts, tuning: Tuning) -> io::Result<Core> {
        let t = now();
        Ok(Core {
            net: Net::new(net)?,
            tun: None,
            hs: Handshaker::new(id.clone(), network, cipher),
            id,
            cipher,
            t: Table::default(),
            lpm: Lpm::default(),
            access: Access::default(),
            circuits: Circuits::default(),
            relay: Relay::default(),
            relays: vec![],
            hosts: HashMap::new(),
            reflectors: vec![],
            tuning: Rc::new(tuning),
            main: [None; 2],
            socks: FastMap::default(),
            notes: VecDeque::new(),
            noks: vec![],
            tap: None,
            groups: vec![],
            queries: vec![],
            desk: None,
            asked: vec![],
            mobile: wwg_base::SMALL,
            nat: wwg_proto::nat::detect(&[]),
            stray: 0,
            version: 0,
            strangers: VecDeque::new(),
            asks: vec![],
            dialing: vec![],
            rx: vec![],
            ctl: vec![],
            back: vec![],
            awake: 0.0,
            lazy: 0.0,
            touched: vec![],
            heap: BinaryHeap::new(),
            hs_wake: f64::INFINITY,
            ask_wake: f64::INFINITY,
            seen: t,
            slept: 0.0,
            trimmed: 0.0,
            drift: unix_ms() as f64 * 1e-3 - now(),
            asleep: wwg_base::asleep(),
            mark: t,
            busy: 0.0,
        })
    }
    pub fn set_tun(&mut self, tun: Tun, tap: bool) -> io::Result<()> {
        self.net.watch(tun.watch())?;
        self.tun = Some(tun);
        self.tap = tap.then(|| l2::virtual_mac(&self.id.id().0));
        Ok(())
    }
    /// 二层模式下本机的 MAC。在此之前就建立的会话（例如发起端与监听端的）也从现在起处理以太头。
    pub fn set_mac(&mut self, mac: Mac) {
        self.tap = Some(mac);
        for x in self.t.peers.iter_mut().flatten() {
            if let Some(c) = x.chan.as_mut().filter(|c| !c.tap) {
                c.ether.get_or_insert_with(|| Box::new(Ether::new(mac, x.macs[0])));
                c.tap = true;
            }
        }
    }
    /// 设定在用的 NOK，第一把用于发送；extra 是额外可用的加入密钥。名单以外的节点能用哪些，另由 `t.doors` 决定。
    pub fn set_keys(&mut self, noks: Vec<Key>, extra: Vec<Key>) {
        let mut all: Vec<Key> = vec![];
        for k in noks.iter().chain(&extra) {
            if !all.contains(k) {
                all.push(k.clone());
            }
        }
        self.hs.set_noks(&all);
        // 对方可能还在用建立会话时的那把密钥盖包头，例如刚用加入密钥入网时。会话还在，就继续认它，但不接受用它发起的握手。
        let live: Vec<Key> = self.t.iter().filter_map(|x| x.1.chan.as_ref()).map(|c| c.key.clone()).collect();
        self.hs.keep_noks(&live);
        let me = self.id.id();
        self.net.set_stream_keys(all.iter().map(|k| crate::dial::stream_key(k, &me)).collect());
        if let Some(first) = noks.first()
            && self.noks.first() != Some(first)
        {
            for p in self.t.peers.iter_mut().flatten() {
                for c in p.chan.iter_mut().flat_map(|c| &mut c.sessions) {
                    c.0.set_nok(first);
                }
            }
            let ids: Vec<_> = self.t.iter().map(|(i, p)| (i, p.id, p.cipher)).collect();
            for (i, id, cipher) in ids {
                self.circuits.set_mask(i, || crate::relay::mask(&id, cipher, first));
            }
        }
        self.noks = noks;
    }
    pub fn open_udp(&mut self, bind: SocketAddr) -> io::Result<SockId> {
        let s = self.net.open_udp(bind)?;
        self.socks.insert(s, Sock { kind: Kind::Udp, remote: None, guest: false, owner: None, reflect: false });
        Ok(s)
    }
    pub fn close_sock(&mut self, s: SockId) {
        self.socks.remove(&s);
        self.net.close(s);
    }

    // ------------------------------------------------------------ 循环

    /// 等到有事可做（或到了 limit），处理一轮。之后上层应取完 `notes`。
    pub fn turn(&mut self, limit: f64) {
        let asked = now();
        let mut until = limit.min(self.hs_wake).min(self.ask_wake);
        if let Some(at) = self.next_due() {
            until = until.min(at as f64 * 1e-6);
        }
        if !self.touched.is_empty() || !self.notes.is_empty() || !self.back.is_empty() {
            until = asked;
        }
        // 忙过之后缓冲池可能有上百 MB。反正要睡一阵，趁这时把整块空着的还给系统。
        if until - asked > 0.3 && asked > self.trimmed + 10.0 && wwg_base::pool_bytes() > KEEP {
            self.trimmed = asked;
            self.net.relax();
            wwg_base::trim();
        }
        self.net.wait((until - asked).max(0.0));
        let start = now();
        self.slept += start - asked;
        let drift = unix_ms() as f64 * 1e-3 - start;
        let jump = drift - std::mem::replace(&mut self.drift, drift);
        if jump > 1.0 {
            let all = wwg_base::asleep();
            let slept = all - std::mem::replace(&mut self.asleep, all);
            self.jumped(start, jump, slept);
        }
        while let Some(e) = self.net.event() {
            self.on_net(start, e);
        }
        // 先取包，再取时间。反过来的话，处理途中新到的包会带上偏早的时刻，最小单向时延偏低，流控会误以为在排队。
        let mut work = false;
        let mut rx = std::mem::take(&mut self.rx);
        while let Some(b) = self.net.recv() {
            let sock = b.sock;
            rx.extend(b.pkts.iter_mut().map(std::mem::take));
            let t = now();
            for mut p in rx.drain(..) {
                self.on_datagram(t, Via::direct(sock, p.from), &mut p.buf, p.len as usize);
            }
            work = true;
        }
        self.rx = rx;
        if self.net.drained() {
            // 晚于它的缺包可能只是还没读到，不算丢。
            self.seen = asked;
        }
        let t = now();
        work |= self.read_tun(t);
        if t >= self.hs_wake {
            self.pump_handshakes(t);
        }
        if t >= self.ask_wake {
            self.ask_wake = self.poll_asks(t);
        }
        while let Some(at) = self.next_due()
            && at as f64 * 1e-6 <= t
        {
            let p = self.heap.pop().map_or(0, |x| x.0.1);
            if let Some(x) = self.t.get_mut(p) {
                x.queued = f64::INFINITY;
                self.touch(p);
            }
        }
        // 处理一个对端可能惊动另一个，例如中继。
        let mut i = 0;
        while let Some(&p) = self.touched.get(i) {
            i += 1;
            if let Some(x) = self.t.get_mut(p) {
                x.touched = false;
                self.poll_peer(t, p);
            }
        }
        self.touched.clear();
        if let Some(tun) = &mut self.tun {
            for b in self.back.drain(..) {
                tun.write(&b);
            }
            tun.flush();
        }
        self.net.tx.flush();
        while let Some(b) = self.net.tx.too_big() {
            self.on_too_big(t, Via::direct(b.sock, b.to), b.len as usize);
        }
        let end = now();
        let dt = end - self.mark;
        if dt > 0.005 {
            let busy = (1.0 - self.slept / dt).clamp(0.0, 1.0);
            self.busy += (busy - self.busy) * (dt / 0.05).min(1.0);
            (self.mark, self.slept) = (end, 0.0);
        }
        let rest = start + NAP - end;
        if work && rest > 2e-5 && end >= self.awake {
            nap(rest);
            let mut took = rest;
            // 苹果的系统有时要过好几毫秒才叫醒，那就暂时不歇：每个包都多等这么久，比多几次系统调用更糟。
            if cfg!(target_vendor = "apple") {
                took = now() - end;
                self.lazy = if took > rest + LATE { (self.lazy * 2.0).clamp(1.0, 64.0) } else { 0.0 };
                self.awake = end + took + self.lazy;
            }
            self.slept += took;
        }
    }
    /// 最早要处理的时刻。堆里改早过的旧时刻先丢掉：留着的话每个都会多叫醒一次，还会再排进一个新的，永远不会变少。
    fn next_due(&mut self) -> Option<u64> {
        let t = &self.t;
        let good = |x: &Reverse<(u64, PeerId)>| t.get(x.0.1).is_some_and(|p| micros(p.queued) == x.0.0);
        if self.heap.len() > 2 * t.peers.len() + 64 {
            self.heap.retain(good);
        }
        while self.heap.peek().is_some_and(|x| !good(x)) {
            self.heap.pop();
        }
        self.heap.peek().map(|x| x.0.0)
    }
    /// 让这个对端在本轮（或下一轮）得到处理。
    #[inline]
    pub fn touch(&mut self, p: PeerId) {
        if let Some(x) = self.t.get_mut(p)
            && !x.touched
        {
            x.touched = true;
            self.touched.push(p);
        }
    }

    /// 到这个时刻要处理一次询问和电路。
    pub(crate) fn ask_by(&mut self, at: f64) {
        self.ask_wake = self.ask_wake.min(at);
    }

    // ------------------------------------------------------------ 收包

    pub(crate) fn on_datagram(&mut self, t: f64, via: Via, buf: &mut Buf, len: usize) {
        if len < SEAL {
            return;
        }
        let table = &self.t;
        let circuit = match self.hs.header(buf.datagram(len), |h| table.known(h)) {
            None => {
                self.stray += 1;
                return;
            }
            Some(Header::Session { index, class, pn }) => {
                if let Some(Slot::Peer(p)) = self.t.index.get(&index) {
                    self.on_session(t, *p, (index, class, pn), via, buf, len);
                }
                return;
            }
            Some(h @ Header::Handshake { .. }) => {
                self.hs.on_datagram(t, unix_ms(), via, h, buf.datagram(len), &self.t);
                return self.pump_handshakes(t);
            }
            Some(Header::Relay { circuit, .. }) => circuit,
        };
        if self.t.index.get(&circuit) == Some(&Slot::Circuit) {
            // 只接受来自该中继已验证地址的包，也不允许中继里再套中继。
            let from = self.circuits.get(circuit).map(|c| c.relay);
            let ok = via.circuit == 0 && from.and_then(|r| self.t.get(r)?.chan.as_ref()).is_some_and(|c| c.by_via.contains_key(&via));
            if ok && len >= HEAD + SEAL {
                buf.datagram(len).copy_within(HEAD.., 0);
                self.on_datagram(t, Via::relay(circuit), buf, len - HEAD);
            }
        } else {
            let mut say = vec![];
            self.relay.forward(t, circuit, &via, buf, len, &mut self.t, &mut self.net.tx, |p, c| say.push((p, c)));
            self.say(say);
        }
    }
    /// 给几个对端各发一个控制帧。
    pub(crate) fn say(&mut self, list: Vec<(PeerId, Control<'static>)>) {
        for (p, c) in list {
            self.control(p, &c);
        }
    }
    /// 排队一个控制帧，走时延最低的路径。
    pub fn control(&mut self, p: PeerId, c: &Control) {
        if let Some(chan) = self.t.get_mut(p).and_then(|x| x.chan.as_mut())
            && let Some(mut b) = c.encode()
        {
            wire::pad(&mut b, 1200);
            chan.link.control(None, &b);
            self.touch(p);
        }
    }
    /// 往可靠流里写一条消息。对方迟迟不收、积压太多时断开，重连后双方从头同步。
    pub fn send_message(&mut self, p: PeerId, msg: &[u8]) {
        let Some(c) = self.t.get_mut(p).and_then(|x| x.chan.as_mut()) else { return };
        if !c.stream.send(msg) {
            return self.close(p);
        }
        (c.flow, c.chores) = (0.0, 0.0);
        self.touch(p);
    }
    /// 可靠流里的内容对方都收到了，或者已经没有连接。
    pub fn sent_all(&self, p: PeerId) -> bool {
        self.t.get(p).and_then(|x| x.chan.as_ref()).is_none_or(|c| c.stream.pending() == 0)
    }
    /// 立即发一个控制帧到指定的地址，不论它是不是已经加入的路径。
    pub(crate) fn send_to(&mut self, p: PeerId, via: &Via, c: &Control) {
        if let Some(chan) = self.t.get_mut(p).and_then(|x| x.chan.as_mut())
            && let Some(mut b) = c.encode()
            && let Some((s, _)) = chan.sessions.last_mut()
        {
            wire::pad(&mut b, 1200);
            transmit(&mut self.net.tx, s, &mut self.circuits, via, 1, chan.link.loose_pn(), &b);
        }
    }

    #[inline]
    fn on_session(&mut self, t: f64, p: PeerId, (index, class, pn): (u32, u8, u64), via: Via, buf: &mut Buf, len: usize) {
        let Some(peer) = self.t.get_mut(p) else { return };
        let n = if let Some(g) = peer.guests.iter().position(|g| g.est.session.local == index) {
            // 对方发起的握手，到这里才证明了它确实是它自称的节点。
            let Some(n) = peer.guests[g].est.session.open(class, pn, buf.datagram(len)) else { return };
            let est = peer.guests.swap_remove(g).est;
            // 更早的那些对方已经不要了；留着的话，扣下的旧包可以把链路换回去。
            let (old, new): (Vec<_>, Vec<_>) = std::mem::take(&mut peer.guests).into_iter().partition(|x| x.est.peer_time < est.peer_time);
            peer.guests = new;
            for x in old {
                self.t.index.remove(&x.est.session.local);
            }
            if !self.adopt(t, p, est, via) {
                return;
            }
            n
        } else {
            let Some(s) = peer.chan.as_mut().and_then(|c| c.session_mut(index)) else { return };
            let Some(n) = s.open(class, pn, buf.datagram(len)) else { return };
            n
        };
        if self.socks.get(&via.sock).is_some_and(|s| s.guest) {
            self.welcome(t, p, via.sock);
        }
        let Some(peer) = self.t.get_mut(p) else { return };
        let Some(chan) = peer.chan.as_deref_mut() else { return };
        chan.replay.mark(class, pn);
        chan.last_rx = t;
        chan.alive.heard(t);
        let path = chan.path(&via);
        let mut data = false;
        let mut up = Up {
            tun: self.tun.as_mut(),
            peer: p,
            lpm: &self.lpm,
            nets: &peer.nets,
            access: &self.access,
            guard: &mut peer.guard,
            now: t,
            load: &mut chan.load,
            data: &mut data,
            ctl: &mut self.ctl,
            ether: chan.ether.as_deref(),
            tap: chan.tap,
            macs: &peer.macs,
            groups: &self.groups,
            queries: &mut self.queries,
        };
        chan.link.on_packet(t, path, class, pn, buf, n, &mut up);
        if data {
            chan.last_data = t;
        }
        if !peer.touched {
            peer.touched = true;
            self.touched.push(p);
        }
        // 还没有验证的地址发来的不只是探测，说明对方已经把它当作正常的路径。
        let mut real = self.ctl.is_empty();
        if !self.ctl.is_empty() {
            let mut list = std::mem::take(&mut self.ctl);
            for (_, b) in list.drain(..) {
                real |= path == u16::MAX && !matches!(Control::decode(&b), Some(Control::Ping { .. } | Control::Pong { .. }));
                self.on_control(t, p, via, len, &b);
            }
            self.ctl = list;
        }
        if path == u16::MAX {
            if real { self.moved(t, p, via) } else { self.meet(t, p, via) }
        }
    }

    fn on_control(&mut self, t: f64, p: PeerId, via: Via, len: usize, body: &[u8]) {
        let Some(c) = Control::decode(body) else { return };
        // 发测试负载很费带宽，同时只为一个对端做。
        let busy = matches!(c, Control::Test { start: true, .. }) && self.t.iter().any(|(i, x)| i != p && x.chan.as_ref().is_some_and(|c| c.serving.is_some()));
        let Some(peer) = self.t.get_mut(p) else { return };
        let member = peer.known();
        let Some(chan) = peer.chan.as_deref_mut() else { return };
        match c {
            Control::Ping { token, .. } => {
                let direct = via.circuit == 0 && self.socks.get(&via.sock).is_some_and(|s| s.remote.is_none());
                let spent = ((now() - t) * 1e6) as u32;
                self.send_to(p, &via, &Control::Pong { token, spent, outer: len as u16, from: direct.then_some(via.to) });
            }
            Control::Pong { token, spent, from, .. } => self.on_pong(t, p, via, token, spent as f64 * 1e-6, from),
            Control::Stream { offset, data } => {
                chan.stream.on_data(offset, data);
                chan.flow = t;
                while let Some(data) = chan.stream.recv() {
                    self.notes.push_back(Note::Message { peer: p, data });
                }
                if chan.stream.broken() {
                    self.close(p);
                }
            }
            Control::StreamAck { next, window, held } => {
                chan.stream.on_ack(t, next, window, held);
                chan.flow = t;
            }
            Control::Paths { ends, .. } => self.on_paths(t, p, &ends),
            Control::Context { confirm, id, head } => {
                let e = chan.ether.get_or_insert_with(|| Box::new(Ether::new([0; 6], [0; 6])));
                e.on_context(confirm, id, head);
                if let Some(b) = e.notice() {
                    chan.link.control(None, &b);
                }
            }
            Control::Close { .. } => self.drop_chan(p),
            // 等待批准的来客也有会话，但不能让本机做这些事。
            Control::StatsReq { .. } | Control::Test { .. } if !member => {}
            Control::StatsReq { token } => {
                let json = if token == crate::test::BRIEF { crate::test::brief(t, chan) } else { crate::test::snapshot(chan) }.to_string();
                self.control(p, &Control::Stats { token, json: json.as_bytes() });
            }
            Control::Stats { json, .. } => {
                let json = json.to_vec();
                if let Some(test) = &mut chan.test {
                    test.on_stats(t, &json);
                }
                self.notes.push_back(Note::Stats { peer: p, json });
            }
            Control::Test { start, secs, kbps, .. } => {
                let best = chan.link.best().and_then(|i| Some((i, chan.routes.get(i as usize)?.as_ref()?.via.circuit != 0)));
                let Some((id, relayed)) = best else { return };
                let secs = if !start || busy || chan.link.on_trial(id) { 0.0 } else { peer.allowance.take(t, secs.min(60) as f64) };
                // 经中继时压着别人的带宽，不能放开跑。
                let most = if relayed { crate::test::RELAYED } else { u32::MAX };
                crate::test::on_request(t, chan, secs, if kbps == 0 { most } else { kbps.min(most) });
                chan.chores = t;
            }
            Control::Relay { op, circuit, node } => self.on_relay(t, p, op, circuit, NodeId(node)),
        }
    }

    // ------------------------------------------------------------ 发包

    /// 从网卡取包，归到各对端的队列。返回是否取到了。
    fn read_tun(&mut self, t: f64) -> bool {
        let Some(tun) = &mut self.tun else { return false };
        let (lpm, access, groups, tap, desk) = (&self.lpm, &self.access, &self.groups, self.tap, self.desk);
        let asked = RefCell::new(&mut self.asked);
        let s = RefCell::new((&mut self.t, &mut self.touched, &mut self.back));
        let mut dial = vec![];
        let mut copies: Vec<Buf> = vec![];
        let mut any = false;
        for _ in 0..64 {
            let route = |f: &mut [u8]| -> Option<((PeerId, usize), usize)> {
                let (table, _, back) = &mut *s.borrow_mut();
                let head = if tap.is_some() { 14 } else { 0 };
                if let Some(d) = desk
                    && (head == 0 || f[..6] == DESK_MAC)
                    && let Some(pkt) = f.get(head..)
                    && dst_of(pkt) == Some(d.at)
                {
                    let r = d.take(pkt, &mut asked.borrow_mut());
                    if r.is_none() && head == 0 {
                        back.extend(ip::unreachable(f, Refusal::NoRoute));
                    }
                    return r.filter(|x| *x).map(|_| ((DESK, 0), crate::chan::MTU + head));
                }
                // 苹果的系统把发给本机 IPv6 隧道地址的包也送进隧道，要还给它。
                if cfg!(target_vendor = "apple") && head == 0 && dst_of(f).is_some_and(|a| access.mine(a)) {
                    let mut b = Buf::new();
                    b.extend_from_slice(f);
                    ip::seal(&mut b);
                    back.push(b);
                    return None;
                }
                let p = if head == 0
                    && let Some(p) = access.lender(f, lpm)
                {
                    p
                } else if head == 0 {
                    let dst = dst_of(f)?;
                    let all = lpm.lookup(dst);
                    // 几个成员都能送到时，用排在最前、现在能连上的。
                    let up = |p: &&PeerId| table.get(**p).is_some_and(|x| !x.lost && (x.chan.is_some() || !x.away));
                    match all.iter().find(up).or(all.first()) {
                        Some(p) if *p != NOWHERE => *p,
                        None if ip::is_group(dst) => return None,
                        _ => {
                            back.extend(ip::unreachable(f, Refusal::NoRoute));
                            return None;
                        }
                    }
                } else {
                    let mac_of = |p: PeerId| table.get(p).and_then(|x| x.macs.first().copied());
                    // 内核按目的地址问 MAC，看不到来源，所以借来的地址发出的帧要改交给出借者。
                    if let Some(m) = l2::ip_of(f).and_then(|p| access.lender(p, lpm)).and_then(mac_of) {
                        f[..6].copy_from_slice(&m);
                    }
                    let lender = |a: IpAddr| access.loans.iter().find(|l| l.0.is_ipv4() == a.is_ipv4() && l.0 != a && is_public(a)).map(|l| l.1);
                    let mac = |a: IpAddr| match desk {
                        Some(d) if d.at == a => Some(DESK_MAC),
                        _ => lpm.lookup(a).first().copied().or_else(|| lender(a)).and_then(mac_of),
                    };
                    match l2::outgoing(f, mac, |g| groups.contains(&g)) {
                        Verdict::Reply(b) => {
                            back.push(b);
                            return None;
                        }
                        Verdict::To(m) => *table.macs.get(&m)?,
                        Verdict::Copy => {
                            let mut b = Buf::new();
                            if f.len() <= 1500 {
                                b.extend_from_slice(&(f.len() as u16).to_be_bytes());
                                b.extend_from_slice(f);
                                copies.push(b);
                            }
                            return None;
                        }
                        Verdict::Drop => return None,
                    }
                };
                let x = table.get_mut(p)?;
                let head = if head == 0 { 0 } else { l2::head_len(f) };
                x.guard.sent(t, &f[head..], p, access);
                let (slot, limit) = match &mut x.chan {
                    Some(c) => (c.link.slot(&f[head..]), c.room(f)),
                    None => (0, crate::chan::MTU),
                };
                ip::clamp_mss(&mut f[head..], limit);
                Some(((p, slot), limit + head))
            };
            let out = |(p, slot): (PeerId, usize), mut b: Buf| {
                let (table, touched, back) = &mut *s.borrow_mut();
                if let (DESK, Some(d)) = (p, desk) {
                    let n = b.len() - 2;
                    b.copy_within(2.., 0);
                    b.resize(n);
                    if let Some(me) = tap {
                        b[..6].copy_from_slice(&me);
                        b[6..12].copy_from_slice(&DESK_MAC);
                    }
                    if d.turn(&mut b[if tap.is_some() { 14 } else { 0 }..]) {
                        back.push(b);
                    }
                    return;
                }
                let Some(x) = table.get_mut(p) else { return };
                if !x.touched {
                    x.touched = true;
                    touched.push(p);
                }
                let Some(c) = &mut x.chan else {
                    if x.dial.is_none() {
                        dial.push(p);
                    }
                    if x.queue.len() < WAITING {
                        x.queue.push(b);
                    }
                    return;
                };
                c.last_out = t;
                enqueue(t, c, slot, b, back);
            };
            match tun.read(route, out) {
                Ok(true) => any = true,
                Ok(false) => break,
                Err(_) => break,
            }
        }
        for b in copies {
            let (table, touched, back) = &mut *s.borrow_mut();
            for (p, x) in table.peers.iter_mut().enumerate() {
                let Some(x) = x else { continue };
                // 没有隧道地址的不是成员，例如控制器。
                if let Some(c) = &mut x.chan
                    && !x.nets.is_empty()
                {
                    let slot = c.link.slot(&b[16..]);
                    enqueue(t, c, slot, b.clone(), back);
                    if !x.touched {
                        x.touched = true;
                        touched.push(p as PeerId);
                    }
                }
            }
        }
        for p in dial {
            self.dial(t, p);
        }
        any
    }

    /// 交给本机一个 IP 包，如同 desk 发来的一样。
    pub fn deliver(&mut self, pkt: Buf) {
        self.back.extend(match self.tap {
            Some(me) => l2::wrap(me, DESK_MAC, &pkt),
            None => Some(pkt),
        });
    }
    /// 由本程序发一个 IP 包给对端，如同从网卡读到的一样。没有会话时丢弃。
    pub fn inject(&mut self, t: f64, p: PeerId, pkt: &[u8]) {
        let Some(x) = self.t.get_mut(p) else { return };
        let Some(c) = &mut x.chan else { return };
        let whole = match (self.tap.filter(|_| c.tap), x.macs.first()) {
            (Some(me), Some(to)) => l2::wrap(*to, me, pkt),
            _ => None,
        };
        let pkt = whole.as_deref().unwrap_or(pkt);
        let mut b = Buf::new();
        b.extend_from_slice(&(pkt.len() as u16).to_be_bytes());
        b.extend_from_slice(pkt);
        c.last_out = t;
        let slot = c.link.slot(&b[2 + if c.tap { 14 } else { 0 }..]);
        enqueue(t, c, slot, b, &mut self.back);
        if !x.touched {
            x.touched = true;
            self.touched.push(p);
        }
    }

    /// 推进一个对端，安排下次处理的时刻。
    fn poll_peer(&mut self, t: f64, p: PeerId) {
        let mut wake = f64::INFINITY;
        if self.t.get(p).is_some_and(|x| x.dial.is_some() || !x.guests.is_empty() || (x.keep && x.chan.is_none())) {
            wake = wake.min(self.poll_dial(t, p));
        }
        if self.t.get(p).and_then(|x| x.chan.as_ref()).is_some_and(|c| t >= c.chores) {
            self.chores(t, p);
        }
        let Some(peer) = self.t.get_mut(p) else { return };
        if let Some(chan) = peer.chan.as_deref_mut() {
            if std::mem::take(&mut chan.alive.back) {
                chan.stream.hurry();
                chan.flow = t;
            }
            if t >= chan.flow {
                let rtt = chan.link.srtt();
                let link = &mut chan.link;
                let max = link.mtu();
                chan.flow = chan.stream.poll(t, rtt, max, |mut b| {
                    wire::pad(&mut b, max);
                    link.control(None, &b);
                });
            }
            let env = Env { seen: self.seen, busy: self.busy, clock: now };
            let mut data = false;
            let Some((session, _)) = chan.sessions.last_mut() else { return };
            let mut out = Wire { tx: &mut self.net.tx, session, routes: &chan.routes, circuits: &mut self.circuits };
            let mut up = Up {
                tun: self.tun.as_mut(),
                peer: p,
                lpm: &self.lpm,
                nets: &peer.nets,
                access: &self.access,
                guard: &mut peer.guard,
                now: t,
                load: &mut chan.load,
                data: &mut data,
                ctl: &mut self.ctl,
                ether: chan.ether.as_deref(),
                tap: chan.tap,
                macs: &peer.macs,
                groups: &self.groups,
                queries: &mut self.queries,
            };
            let want = chan.link.want();
            wake = wake.min(chan.link.poll(t, &env, &mut out, &mut up)).min(chan.flow);
            if chan.link.want() > want {
                chan.chores = t; // 要补开承载
            }
            wake = wake.min(chan.chores);
        }
        let lost = match &peer.chan {
            Some(c) => c.alive.down_for(t) > GIVE_UP,
            None => peer.fails > 0 || peer.lost,
        };
        if lost != peer.lost {
            peer.lost = lost;
            self.notes.push_back(Note::Lost { peer: p });
        }
        peer.wake = wake;
        if wake < peer.queued {
            peer.queued = wake;
            self.heap.push(Reverse((micros(wake), p)));
        }
    }

    // ------------------------------------------------------------ 握手与会话

    pub(crate) fn pump_handshakes(&mut self, t: f64) {
        self.hs_wake = self.hs.poll(t);
        loop {
            let mut idle = true;
            while let Some(e) = self.hs.event() {
                idle = false;
                self.on_handshake(t, e);
            }
            while let Some(o) = self.hs.output() {
                idle = false;
                match o.to {
                    To::Addr(via) => {
                        // 对方的握手消息通过了认证，可以应答；连接要等会话的包到了才长期留着。
                        if self.socks.get(&via.sock).is_some_and(|s| s.guest) {
                            self.net.admit(via.sock, t + HANDSHAKE);
                        }
                        self.send_raw(&via, &o.piece.seal());
                    }
                    To::All(n) => self.send_all(n, o.piece),
                }
            }
            if idle {
                return;
            }
            self.hs_wake = self.hs_wake.min(self.hs.poll(t));
        }
    }
    pub(crate) fn send_raw(&mut self, via: &Via, data: &[u8]) {
        let tx = &mut self.net.tx;
        if via.circuit == 0 {
            if let Some(o) = tx.slot(via.sock, via.to, 1, data.len()) {
                o.copy_from_slice(data);
            }
        } else if let Some(c) = self.circuits.get_mut(via.circuit)
            && let Some(o) = tx.slot(c.sock, c.to, 1, data.len() + HEAD)
        {
            o[..HEAD].copy_from_slice(&c.head(data));
            o[HEAD..].copy_from_slice(data);
        }
    }
    fn on_handshake(&mut self, t: f64, e: Event<Via>) {
        match e {
            Event::Established(est) => {
                let p = match self.t.find(&est.peer) {
                    Some(p) => p,
                    // 用加入密钥来的新设备，身份由控制器核对。
                    None => {
                        if self.strangers.len() >= STRANGERS
                            && let Some(old) = self.strangers.pop_front()
                            && self.t.get(old.0).is_some_and(|x| x.id == old.1 && x.stranger())
                        {
                            self.t.remove(old.0);
                        }
                        let p = self.t.insert(est.peer, "", est.session.cipher);
                        self.strangers.push_back((p, est.peer));
                        p
                    }
                };
                self.t.index.insert(est.session.local, Slot::Peer(p));
                let Some(peer) = self.t.get_mut(p) else { return };
                if est.initiator {
                    // 双方各发起了一次时，两端必须选中同一个会话：以编号较大的一方发起的为准。
                    if self.id.id() > est.peer {
                        for g in std::mem::take(&mut peer.guests) {
                            self.t.index.remove(&g.est.session.local);
                        }
                    }
                    let from = est.from;
                    if !self.adopt(t, p, est, from) {
                        self.dial_failed(t, p); // 握手途中链路没有了，过一会儿重来
                    }
                } else {
                    // 任何成员都能冒充别人发起握手。满了就从来得最多的地址里去掉最早的，真正的对端不会被挤掉。
                    if peer.guests.len() >= GUESTS {
                        let from = |g: &Guest| (g.est.from.circuit, g.est.from.to.ip());
                        let many = |g: &Guest| peer.guests.iter().filter(|x| from(x) == from(g)).count();
                        let i = (0..GUESTS).rev().max_by_key(|&i| many(&peer.guests[i])).expect("GUESTS 不为零");
                        let old = peer.guests.remove(i);
                        self.t.index.remove(&old.est.session.local);
                    }
                    let Some(peer) = self.t.get_mut(p) else { return };
                    peer.guests.push(Guest { est, until: t + UNCONFIRMED_LIFE });
                }
                self.touch(p);
            }
            Event::PeerKey { peer, kem, .. } => {
                if let Some(x) = self.t.find(&peer).and_then(|p| self.t.get_mut(p)) {
                    x.kem = Some(kem);
                }
            }
            Event::NeedKey { .. } => {}
            Event::Failed { number, .. } => {
                if let Some(i) = self.dialing.iter().position(|d| d.0 == number) {
                    let p = self.dialing.swap_remove(i).1;
                    self.dial_failed(t, p);
                }
            }
        }
    }

    /// 启用一次握手的结果：接续原有的链路，或者换成新的。要接续的链路已经不在了时不用它，返回 false：
    /// 它的包号属于旧链路，算到新链路上会让之后的包都被当成重放。
    fn adopt(&mut self, t: f64, p: PeerId, est: Box<wwg_crypto::Established<Via>>, via: Via) -> bool {
        let est = *est;
        let Some(peer) = self.t.get_mut(p) else { return false };
        let same = peer.chan.as_ref().is_some_and(|c| (c.boot, c.peer_boot) == (est.boot, est.peer_boot));
        if est.resumed && !same {
            self.t.index.remove(&est.session.local);
            return false;
        }
        peer.kem = Some(est.peer_kem.clone());
        peer.last_time = est.peer_time;
        peer.fails = 0;
        self.hs.cancel(&est.peer);
        let mut again = vec![];
        if est.resumed {
            let c = peer.chan.as_mut().expect("刚检查过");
            for s in &mut c.sessions {
                s.1 = s.1.min(t + OLD_KEY);
            }
            c.sessions.push((est.session, f64::INFINITY));
            (c.key, c.chores) = (est.nok, t);
            c.renew(t);
        } else {
            let mut link = Link::new(t, self.tuning.clone(), random_u64());
            let old = peer.chan.take();
            if let Some(mut o) = old {
                link.inherit(&mut o.link);
                // 对方重启了，原来的路径多半还能用，逐条重新验证。
                again = o.iter().filter(|r| !r.1.own).map(|r| r.1.via).collect();
                self.bury(p, *o, Some(via.sock));
            }
            let mut c = Chan::new(t, link, est.session, est.nok.clone(), est.boot, est.peer_boot);
            let peer = self.t.get_mut(p).expect("刚检查过");
            if let Some(mac) = self.tap {
                (c.ether, c.tap) = (Some(Box::new(Ether::new(mac, peer.macs[0]))), true);
            }
            for b in peer.queue.drain(..) {
                let slot = c.link.slot(&b[2..]);
                enqueue(t, &mut c, slot, b, &mut self.back);
            }
            c.last_out = t;
            peer.chan = Some(Box::new(c));
            self.notes.push_back(Note::Up { peer: p, h2: est.h2, key: est.nok, kem: est.peer_kem });
        }
        let dial = self.end_dial(p);
        // 来源地址可以伪造，握手通了也不能说明对方在那里。先用着，但得到证明之前只发很少的数据。
        self.add_route(t, p, via, est.rtt.unwrap_or(0.0), false);
        // 立即发一个包：响应方收到能解开的包才会启用新密钥。它的回音同时证明了地址。
        self.prove(t, p, via);
        for v in again.into_iter().chain(dial) {
            self.meet(t, p, v);
        }
        self.punch(t, p);
        self.touch(p);
        true
    }
    /// 别人连进来的流上收到了会话的包：归这个对端所有，可以长期留着。每个对端只能留几条，多了关掉最早的。
    fn welcome(&mut self, t: f64, p: PeerId, sock: SockId) {
        let old = self.inbound(p);
        if let Some(s) = self.socks.get_mut(&sock) {
            (s.guest, s.owner) = (false, Some((p, t)));
            self.net.confirm(sock);
        }
        if old.len() < INBOUND {
            return;
        }
        let used = |s: SockId| self.t.get(p).and_then(|x| x.chan.as_ref()?.iter().find(|r| r.1.via.sock == s && r.1.via.circuit == 0).map(|r| r.0));
        let spare = old.iter().map(|x| (used(x.1), x.1)).min_by_key(|x| x.0.is_some()).expect("刚数过");
        match spare {
            (Some(id), _) => self.drop_route(t, p, id),
            (None, s) => self.close_sock(s),
        }
    }
    /// 对端连进来的流，早的在前。
    fn inbound(&self, p: PeerId) -> Vec<(f64, SockId)> {
        let mut v: Vec<_> = self.socks.iter().filter_map(|(s, x)| Some((x.owner.filter(|o| o.0 == p)?.1, *s))).collect();
        v.sort_by(|a, b| a.0.total_cmp(&b.0));
        v
    }
    /// 链路没有了：清除它的索引和专用的套接字，正用着的 keep 除外。
    fn bury(&mut self, p: PeerId, c: Chan, keep: Option<SockId>) {
        for (s, _) in &c.sessions {
            self.t.index.remove(&s.local);
        }
        let own = c.routes.iter().flatten().filter(|r| r.own).map(|r| r.via.sock);
        let own: Vec<SockId> =
            own.chain(c.probes.iter().filter(|x| x.own).map(|x| x.via.sock)).chain(c.punch.iter().flat_map(|x| x.socks.iter().copied())).collect();
        for s in own.into_iter().chain(self.inbound(p).into_iter().map(|x| x.1)).filter(|s| Some(*s) != keep) {
            self.close_sock(s);
        }
        self.asks.retain(|a| a.peer != p && a.extra != Some(p));
    }
    /// 主动断开。
    pub fn close(&mut self, p: PeerId) {
        let vias: Vec<Via> = self.t.get(p).and_then(|x| x.chan.as_ref()).map(|c| c.iter().take(2).map(|r| r.1.via).collect()).unwrap_or_default();
        for v in vias {
            self.send_to(p, &v, &Control::Close { reason: 0 });
        }
        self.drop_chan(p);
    }
    pub(crate) fn drop_chan(&mut self, p: PeerId) {
        let Some(c) = self.t.get_mut(p).and_then(|x| x.chan.take()) else { return };
        self.bury(p, *c, None);
        self.relay.forget(p, &mut self.t);
        self.notes.push_back(Note::Down { peer: p });
        self.touch(p);
    }
    /// 不再是成员：断开并清除一切。
    pub fn remove(&mut self, p: PeerId) {
        self.close(p);
        self.end_dial(p);
        let Some(x) = self.t.get(p) else { return };
        self.hs.cancel(&x.id);
        for c in x.circuits.clone() {
            self.drop_circuit(c);
        }
        let through: Vec<u32> = self.circuits.iter().filter(|c| c.1.relay == p).map(|c| c.0).collect();
        for c in through {
            self.drop_circuit(c);
        }
        self.t.remove(p);
    }

    fn on_net(&mut self, t: f64, e: NetEvent) {
        match e {
            NetEvent::Accepted { sock, listener, remote } => {
                let kind = self.socks.get(&listener).map_or(Kind::Tcp, |s| s.kind);
                self.socks.insert(sock, Sock { kind, remote: Some(remote), guest: true, owner: None, reflect: false });
            }
            NetEvent::Connected(sock) => self.on_connected(t, sock),
            NetEvent::Closed(sock) => {
                self.socks.remove(&sock);
                self.on_closed(t, sock);
            }
        }
    }
    /// 登记一个监听的套接字。
    pub fn listen(&mut self, kind: Kind, bind: SocketAddr) -> io::Result<SockId> {
        let s = self.net.listen(kind, bind)?;
        self.socks.insert(s, Sock { kind, remote: None, guest: false, owner: None, reflect: false });
        Ok(s)
    }
    pub fn endpoint(&self, e: &Endpoint) -> Option<Via> {
        (e.carrier == wwg_control::Carrier::Udp).then(|| self.direct(e.addr)).flatten()
    }
    pub(crate) fn direct(&self, to: SocketAddr) -> Option<Via> {
        self.main[to.is_ipv6() as usize].map(|s| Via::direct(s, to))
    }
}

/// 堆里的时刻。用整数，好与排进去的那一刻精确比较。
fn micros(t: f64) -> u64 {
    (t * 1e6) as u64
}

/// 进入链路的队列。超过上限的先分片，不能分片的告诉本机。TAP 模式下先处理以太头。
fn enqueue(t: f64, c: &mut Chan, slot: usize, mut b: Buf, back: &mut Vec<Buf>) {
    let limit = c.room(&b[2..]);
    let head = if c.tap { l2::head_len(&b[2..]) } else { 0 };
    if b.len() - 2 > limit + head {
        let (eth, pkt) = b[2..].split_at(head);
        let mut parts = vec![];
        if !ip::fragment(eth, pkt, limit, |x| parts.push(x)) {
            if let Some(e) = ip::too_big(pkt, limit) {
                back.extend(if head == 0 { Some(e) } else { l2::wrap(eth[6..12].try_into().unwrap(), eth[..6].try_into().unwrap(), &e) });
            }
            return;
        }
        for x in parts {
            enqueue(t, c, slot, x, back);
        }
        return;
    }
    if let Some(e) = c.ether.as_mut().filter(|_| c.tap) {
        let ok = e.pack(t, &mut b);
        if let Some(n) = e.notice() {
            c.link.control(None, &n);
        }
        if !ok {
            return;
        }
    }
    c.link.push(t, slot, b);
}

fn nap(secs: f64) {
    #[cfg(target_os = "linux")]
    {
        let ts = libc::timespec { tv_sec: 0, tv_nsec: (secs * 1e9) as i64 };
        // 安全性：只读取 ts，第二个参数允许为空。
        unsafe { libc::nanosleep(&ts, std::ptr::null_mut()) };
    }
    #[cfg(not(target_os = "linux"))]
    std::thread::sleep(std::time::Duration::from_secs_f64(secs));
}
