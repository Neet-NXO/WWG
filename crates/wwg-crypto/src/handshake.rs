//! 握手状态机：三次 ML-KEM-768 封装，一个往返，双向认证。不做 I/O，时间由外部传入。
//!
//! 每次调用 `start`、`on_datagram`、`poll` 之后，上层都应取完 `event` 和 `output`：
//! 事件里的新会话登记之后，它的索引才认得出来。
use crate::fragment::{Joint, Piece, Route, Seen, Sender, Symbol};
use crate::header::{BLIND, Header, INDEX_LIMIT, Nok, parse};
use crate::keys::{EPOCH_LAST, Setup};
use crate::{Aead, Cipher, Identity, Key, NetworkId, NodeId, Session, TAG, hash, kdf, kem, sign};
use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{Hash, Hasher};
use std::sync::Arc;
use wwg_base::{SMALL, rand_range, random_below, random_u64};

const M1: u8 = 1;
const M2: u8 = 2;
const COOKIE: u8 = 3;
const NEEDKEY: u8 = 4;
const GETKEY: u8 = 5;
const KEY: u8 = 6;
const PUNCH: u8 = 7;

const FLAG_KEY: u32 = 1;
const FLAG_RESUMED: u32 = 1;
const FLAG_CHACHA: u32 = 2;

/// 从开始到放弃，秒。
const GIVE_UP: f64 = 30.0;
/// 未确认的会话应当保留这么久：这段时间里还可能补发 M2，对端随后就会用它。
pub const UNCONFIRMED_LIFE: f64 = GIVE_UP + 5.0;
/// 重发间隔的上限（抖动之前）。
const BACKOFF_MAX: f64 = 5.0;
/// 双方同时发起时，NodeID 较大的一方在这段时间内不理会对方的 M1。
const PRECEDENCE: f64 = 2.0;
/// 重组：同时进行的个数、每个来源的个数、最后一个符号之后保留的时长。
const JOINTS: usize = if SMALL { 32 } else { 256 };
const JOINTS_EACH: usize = 4;
const JOINT_LIFE: f64 = 10.0;
/// 已经作出的应答保留多久、保留多少：请求的后续符号到达时，用它补发应答，不重新计算。
const ANSWERS: usize = if SMALL { 64 } else { 1024 };
const ANSWER_LIFE: f64 = UNCONFIRMED_LIFE;
/// 同一轮重发的各个符号只触发一次补发。
const ANSWER_GAP: f64 = 0.03;
/// 待发数据报的上限，防止上层迟迟不取时无限增长。
const QUEUE: usize = if SMALL { 512 } else { 4096 };
/// 一次握手里最多重新生成几次请求。
const REBUILDS: u8 = 4;
/// 一轮重发之内最多为几个伪造的 M2 花费算力，其中同一来源的几个。
const FORGED: usize = 32;
const FORGED_EACH: usize = 4;
/// 记住最近多少个请求数据报。
const SALTS: usize = if SMALL { 512 } else { 4096 };

/// 上层所知的对端资料。
#[derive(Clone, Debug, Default)]
pub struct Peer {
    /// 对端的 KEM 公钥；没有时状态机会自动索取。
    pub kem: Option<Box<kem::Public>>,
    /// 成员记录里的 `hash([KEM 公钥])`，用来核对对方附上的公钥。
    pub kem_hash: Option<[u8; 32]>,
    /// 新设备来加入：附上的公钥无从核对，照样接受，上层必须在确认身份时自行核对 NodeID。
    /// 其余没有 `kem_hash` 的一律不接受附上的公钥，否则任何成员都能冒充它，例如冒充控制器。
    pub open: bool,
    /// 上次握手里对端的时间戳，见 [`Established::peer_time`]；没有时为 0。
    pub last_time: u64,
    /// 与对端现有的链路。没有链路，或者希望重新开始时为 None。
    pub link: Option<LinkState>,
    pub psk: Option<Key>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkState {
    /// 本机和对端的启动号。
    pub boot: u64,
    pub peer_boot: u64,
    /// 本机两类流的下一个包号所在的纪元（PN >> 22）。
    pub epochs: [u32; 2],
}

/// 握手过程中向上层查询。
pub trait Directory {
    /// 对端的资料；None 表示不与它握手。`nok` 是这次握手所用的那一把：
    /// 名单以外的节点，只有用加入密钥来的才应放行。
    fn peer(&self, id: &NodeId, nok: &Key) -> Option<Peer>;
    /// 索引没有被会话或中继电路占用。
    fn index_free(&self, index: u32) -> bool;
}

/// 向谁发起握手。
#[derive(Clone, Debug)]
pub struct Target {
    pub peer: NodeId,
    /// 对端在成员记录里声明的加密方式；没有记录时（加入网络）用 Aes。
    pub cipher: Cipher,
    /// 用哪一把 NOK；None 为第一把。加入网络时填加入密钥。
    pub nok: Option<Key>,
    /// 在 M1 里附上本机公钥。加入网络时必须为 true。
    pub attach_key: bool,
    /// 往返时间的估计，秒。
    pub rtt: Option<f64>,
    /// 已知丢包超过 10%，多发一个冗余符号。
    pub lossy: bool,
}
impl Target {
    pub fn new(peer: NodeId, cipher: Cipher) -> Target {
        Target { peer, cipher, nok: None, attach_key: false, rtt: None, lossy: false }
    }
}

/// 发往哪里。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum To<A> {
    Addr(A),
    /// `start` 返回的那个握手号的全部候选地址。
    All(u32),
}
/// 待发的一个符号。每发往一个地址，都要重新 [`Piece::seal`] 一次：
/// 同样的字节出现在几条路径上，既能让人把它们联系起来，也会被对方当作重放。
#[derive(Clone, Debug)]
pub struct Out<A> {
    pub to: To<A>,
    pub piece: Piece,
}

#[derive(Debug)]
pub enum Event<A> {
    Established(Box<Established<A>>),
    /// 索取到对端的公钥，已核对两把公钥的散列就是 peer。握手会自动继续，上层只需存下来。
    PeerKey {
        number: u32,
        peer: NodeId,
        kem: Box<kem::Public>,
        dsa: Box<[u8; sign::PUBLIC]>,
    },
    /// 对端没有我们的公钥，已自动附上重发。
    NeedKey {
        number: u32,
        peer: NodeId,
    },
    /// 放弃了：超时、Directory 不允许，或者握手期间链路状态变了。是否再来由上层决定。
    Failed {
        number: u32,
        peer: NodeId,
    },
}

/// 握手完成。响应方在发出 M2 时就产生，这时 `session.confirmed` 为 false：
/// 任何成员都能冒充别人发 M1，收到第一个能解开的传输包之后，才能证明对方就是 `peer`。
///
/// 双方的握手可能都完成。两端必须选中同一个会话，否则各用各的，互相收不到。规则是：
/// 发起方立即启用新会话，这时本机的 NodeID 若大于对端，就丢弃对端发起、尚未确认的会话；
/// 较小的一方留着它们，哪一个得到确认就改用哪一个。
#[derive(Debug)]
pub struct Established<A> {
    /// 发起方：`start` 返回的握手号。响应方：对方的握手号。
    pub number: u32,
    pub session: Session,
    pub initiator: bool,
    pub peer: NodeId,
    /// 对端确实持有私钥的那把公钥。登记名单以外的节点时，必须核对它就是编号里的那一把：
    /// 否则有人能用别人的 KEM 公钥登记，再把发给自己的握手转给那个人，使两端认错对方。
    pub peer_kem: Box<kem::Public>,
    /// 握手散列，两端相同。
    pub h2: [u8; 32],
    /// 这次握手所用的 NOK（或加入密钥）。
    pub nok: Key,
    /// 收到最后一个分片的地址。
    pub from: A,
    /// 沿用现有的链路状态；为 false 时双方都新建链路，包号从 0 开始。
    pub resumed: bool,
    /// 这条链路两端的启动号，新建的链路也用它们。
    pub boot: u64,
    pub peer_boot: u64,
    /// 对端的时间戳。会话确认之后存为 `Peer::last_time`，直接覆盖，不取较大值。
    pub peer_time: u64,
    /// 往返时间；只有发起方在没有重发的情况下才测得准。
    pub rtt: Option<f64>,
}

/// 本机发起的一次握手。
struct Attempt<A> {
    /// `start` 返回的号。重新生成请求时线上的握手号会变，它不变。
    handle: u32,
    peer: NodeId,
    kem: Option<Box<kem::Public>>,
    attach: bool,
    redundancy: usize,
    cookie: Option<[u8; 16]>,
    /// 给出 cookie 的地址。cookie 只对它有效，下一轮只发往这里；再往后仍发往全部地址，
    /// 否则一个伪造的 COOKIE 就能把整次握手引到别处。
    via: Option<A>,
    send: Sender,
    /// None 表示还在索取公钥。
    offer: Option<Offer>,
    /// 本次请求发出的时刻；重发过就不能用来测往返时间。
    clean: Option<f64>,
    base: f64,
    round: i32,
    next: f64,
    deadline: f64,
    rebuilds: u8,
    /// 本轮里伪造 M2 的来源，每个伪造的记一次。
    forged: Vec<A>,
    /// 已经给对方的握手让过路。
    yielded: bool,
}
/// 发出 M1 之后要记住的内容。ct_s 和 c1 就在 `send` 里。
struct Offer {
    secret: kem::Secret,
    h0: [u8; 32],
    chain: Key,
    body: usize,
    index: u32,
    boot: u64,
    link: Option<LinkState>,
}

/// 正在重组的消息。
struct Pending<A> {
    from: A,
    nok: usize,
    response: bool,
    number: u32,
    joint: Joint,
    /// 收到的字节数。
    rx: usize,
    /// 最近一次有动静的先后次序。同一批包的时刻相同，不能用时刻来比。
    order: u64,
    until: f64,
}

/// 已经作出的应答。
struct Answer<A> {
    from: A,
    /// M1 内容的散列；同一条 M1 从别的地址到达时照样应答，不再计算。
    digest: Option<[u8; 32]>,
    send: Sender,
    seen: Seen,
    /// 收到的字节数，以及发出的字节数的上界：地址未验证，发出的不得超过收到的 3 倍。
    rx: usize,
    tx: usize,
    owed: usize,
    last: f64,
    until: f64,
}

/// 一条重组好的消息从哪里来。
struct Origin<A> {
    from: A,
    nok: Key,
    number: u32,
    seen: Seen,
    rx: usize,
}

/// 数据报从哪里来。
pub trait Source: Copy + Eq + Hash {
    /// 属于哪个网络。限额按它计算，换端口或在同一个 IPv6 网段里换地址都算同一个。
    fn place(&self) -> u64;
}

/// 每秒处理的 M1 数目：先不设限，多了要求带 cookie，再多就丢弃。每条约需 0.1 ms 算力。
struct Load {
    since: f64,
    total: u32,
    by: HashMap<u64, u32>,
}
const LOAD_FREE: u32 = 64;
const LOAD_MOST: u32 = if SMALL { 128 } else { 512 };
/// 每个来源带着有效 cookie 时的上限。同一个地址后面可能有许多成员。
const LOAD_EACH: u32 = 32;
enum Admit {
    Yes,
    AskCookie,
    Drop,
}
impl Load {
    fn admit(&mut self, now: f64, from: impl Source, proven: impl FnOnce() -> bool) -> Admit {
        if now - self.since >= 1.0 {
            self.since = now;
            self.total = 0;
            self.by.clear();
        }
        if self.total >= LOAD_FREE {
            if !proven() {
                return Admit::AskCookie;
            }
            if self.total >= LOAD_MOST {
                return Admit::Drop;
            }
            let n = self.by.entry(from.place()).or_insert(0);
            if *n >= LOAD_EACH {
                return Admit::Drop;
            }
            *n += 1;
        }
        self.total += 1;
        Admit::Yes
    }
}

/// 最近见过的请求数据报的盐。路径上的人没有 NOK，也能把录下的数据报原样重放；
/// 照常应答就等于告诉他这里是什么。合法的发送方从不把同样的字节发送两次。
/// 时间戳要等会话确认之后才起作用，在那之前只靠它识别。
#[derive(Default)]
struct Salts {
    recent: HashSet<u64>,
    older: HashSet<u64>,
}
impl Salts {
    /// 是不是重放。没有见过的记下来；满了就丢掉较早的一半。
    fn replayed(&mut self, salt: u64) -> bool {
        if self.older.contains(&salt) {
            return true;
        }
        if self.recent.len() >= SALTS {
            std::mem::swap(&mut self.recent, &mut self.older);
            self.recent.clear();
        }
        !self.recent.insert(salt)
    }
}

pub struct Handshaker<A> {
    id: Arc<Identity>,
    network: NetworkId,
    cipher: Cipher,
    noks: Vec<Nok>,
    attempts: Vec<Attempt<A>>,
    /// 最近向谁发起过、首个 M1 发出的时刻，用来裁决同时发起。
    offered: Vec<(NodeId, f64)>,
    pending: Vec<Pending<A>>,
    order: u64,
    answers: VecDeque<Answer<A>>,
    salts: Salts,
    load: Load,
    cookie: Key,
    /// 上次用过的时间戳，保证严格递增。
    clock: u64,
    out: VecDeque<Out<A>>,
    events: VecDeque<Event<A>>,
}

impl<A: Source> Handshaker<A> {
    /// cipher 是本机在成员记录里声明的加密方式。
    pub fn new(id: Arc<Identity>, network: NetworkId, cipher: Cipher) -> Self {
        Handshaker {
            id,
            network,
            cipher,
            noks: vec![],
            attempts: vec![],
            offered: vec![],
            pending: vec![],
            order: 0,
            answers: VecDeque::new(),
            salts: Salts::default(),
            load: Load { since: f64::NEG_INFINITY, total: 0, by: HashMap::new() },
            cookie: Key::random(),
            clock: 0,
            out: VecDeque::new(),
            events: VecDeque::new(),
        }
    }
    /// 用过的最大时间戳。存盘，下次启动时交给 [`Handshaker::set_clock`]。
    pub fn clock(&self) -> u64 {
        self.clock
    }
    /// 此后的时间戳都大于它。对方只接受比上次大的，系统时间曾经偏快、纠正后又重启，就会一直连不上。
    pub fn set_clock(&mut self, floor: u64) {
        self.clock = self.clock.max(floor);
    }
    /// 设定在用的各把 NOK：第一把用于发起，其余（旧的 NOK、加入密钥）只用于应答。
    /// 进行中的握手继续用原来的那一把，只要它还在表里。
    pub fn set_noks(&mut self, keys: &[Key]) {
        self.noks = keys.iter().map(|k| Nok::new(k, &self.id.id(), self.cipher)).collect();
        self.pending.clear(); // 里面记的是序号；对方的下一轮重发足以重新凑齐
    }
    /// 另外认得这些密钥，在 `set_noks` 之后调用。它们已经过期，只因现存的会话还用它们盖包头而留着：
    /// 本机发起的握手仍可收应答，别人用它们发起的一概不理，否则被移出的成员可以一直用旧密钥索取公钥。
    pub fn keep_noks(&mut self, keys: &[Key]) {
        for k in keys {
            if !self.noks.iter().any(|n| n.key == *k) {
                let mut n = Nok::new(k, &self.id.id(), self.cipher);
                n.old = true;
                self.noks.push(n);
            }
        }
    }
    /// 去掉头部掩码。known 判断会话或电路的索引是否存在、包号是否合理，
    /// 会话可用 `Session::expects` 和 `Replay::fresh`。
    #[inline]
    pub fn header(&self, datagram: &[u8], known: impl FnMut(&Header) -> bool) -> Option<Header> {
        parse(&self.noks, !self.attempts.is_empty(), datagram, known)
    }
    /// 索引被进行中的握手占用，分配中继电路号时要避开。
    pub fn index_used(&self, index: u32) -> bool {
        self.attempts.iter().any(|a| a.offer.as_ref().is_some_and(|o| o.index == index))
    }

    /// 发起握手，返回握手号。同一对端、同一把 NOK 已有握手在进行时，返回它的号。
    /// 没有对端公钥时先索取。
    pub fn start(&mut self, now: f64, unix_ms: u64, target: Target, dir: &impl Directory) -> u32 {
        let nok = target.nok.or_else(|| self.noks.first().map(|n| n.key.clone()));
        if let Some(a) = self.attempts.iter().find(|a| a.peer == target.peer && Some(&a.send.route().nok) == nok.as_ref()) {
            return a.handle;
        }
        let number = self.free_number();
        let known = nok.and_then(|nok| dir.peer(&target.peer, &nok).map(|p| (nok, p)));
        let Some((nok, peer)) = known else {
            self.events.push_back(Event::Failed { number, peer: target.peer });
            return number;
        };
        let route = Route { nok, to: target.peer, cipher: target.cipher };
        let mut ask = vec![GETKEY];
        if peer.kem.is_none() {
            ask.extend(self.id.id().0);
            ask.extend(self.tick(unix_ms).to_be_bytes());
        }
        let mut a = Attempt {
            handle: number,
            peer: target.peer,
            attach: target.attach_key,
            redundancy: 1 + target.lossy as usize,
            cookie: None,
            via: None,
            send: Sender::padded(route, number, ask),
            offer: None,
            clean: None,
            base: target.rtt.map_or(0.5, |r| (1.5 * r).clamp(0.05, BACKOFF_MAX)),
            round: 0,
            next: now,
            deadline: now + GIVE_UP,
            rebuilds: 0,
            forged: vec![],
            yielded: false,
            kem: peer.kem.clone(),
        };
        let ok = a.kem.is_none() || self.offer(&mut a, number, now, unix_ms, &peer, dir);
        self.launch(a, ok, now);
        number
    }
    /// 不再与 peer 握手：已经有了确认过的会话，或者不再需要。也不再补发给它的 M2；
    /// 先更新 `Peer::last_time` 再调用，此后重放的旧 M1 就得不到应答。
    pub fn cancel(&mut self, peer: &NodeId) {
        self.attempts.retain(|a| a.peer != *peer);
        self.answers.retain(|a| a.send.route().to != *peer);
    }
    /// 发一个打洞包。对端收到即丢弃，只为在本侧 NAT 上建立映射。
    pub fn punch(&mut self, to: A, peer: &NodeId, cipher: Cipher) {
        if let Some(nok) = self.noks.first() {
            let route = Route { nok: nok.key.clone(), to: *peer, cipher };
            // 只有一个符号，对端不必为它保留重组状态。
            if let Some(piece) = Sender::split(route, random_below(1 << 24) as u32, false, vec![PUNCH], 1).next() {
                push(&mut self.out, To::Addr(to), piece);
            }
        }
    }

    /// 重发和超时。返回下次醒来的时刻；没有事情时为无穷大。
    pub fn poll(&mut self, now: f64) -> f64 {
        let Self { attempts, events, out, .. } = self;
        attempts.retain_mut(|a| {
            if now >= a.deadline {
                events.push_back(Event::Failed { number: a.handle, peer: a.peer });
                return false;
            }
            if now >= a.next {
                a.clean = None;
                // 整轮都丢了也能单凭下一轮凑齐，所以每轮发 k 个新符号；旧符号继续有效。
                a.round(0, now, out);
            }
            true
        });
        self.pending.retain(|p| now < p.until);
        self.answers.retain(|a| now < a.until);
        let times = self.attempts.iter().map(|a| a.next.min(a.deadline));
        let times = times.chain(self.pending.iter().map(|p| p.until)).chain(self.answers.iter().map(|a| a.until));
        times.fold(f64::INFINITY, f64::min)
    }
    pub fn output(&mut self) -> Option<Out<A>> {
        self.out.pop_front()
    }
    pub fn event(&mut self) -> Option<Event<A>> {
        self.events.pop_front()
    }

    /// 处理一个握手数据报，h 来自 [`Handshaker::header`]。
    pub fn on_datagram(&mut self, now: f64, unix_ms: u64, from: A, h: Header, data: &mut [u8], dir: &impl Directory) {
        let Header::Handshake { nok, blind, response, number, symbol, k } = h else { return };
        let Some(n) = self.noks.get(nok).filter(|n| response || !n.old) else { return };
        let attempt = self.attempts.iter().position(|a| a.send.number() == number && a.send.route().nok == n.key);
        if response && attempt.is_none() {
            return;
        }
        let len = data.len();
        let me = if blind { BLIND } else { (self.id.id(), self.cipher) };
        let Some(s) = Symbol::open(&n.prk, me, response, (number, symbol, k), data) else { return };
        if !response && self.salts.replayed(s.salt) {
            return;
        }
        if !response && let Some(a) = self.answers.iter_mut().find(|a| a.from == from && a.send.number() == number && a.send.route().nok == n.key) {
            // 已经应答过的请求又来了新符号，说明对方没有收齐应答。
            if a.seen.insert(symbol) {
                a.rx += len;
                if now - a.last >= ANSWER_GAP {
                    a.owed = a.owed.max(a.send.k());
                    a.last = now;
                }
                a.flush(&mut self.out);
            }
            return;
        }
        let key = n.key.clone();
        let Some((text, seen, rx)) = self.gather(now, from, nok, response, &s, len) else { return };
        let origin = Origin { from, nok: key, number, seen, rx };
        // 解析失败或内容不对时一律沉默。
        let _ = match (attempt, text[0]) {
            (_, M1) if !response => self.on_m1(now, unix_ms, origin, &text, dir),
            (_, GETKEY) if !response => self.on_getkey(now, origin, &text, dir),
            (Some(i), M2) if response => self.on_m2(now, from, i, &text, dir),
            (Some(i), COOKIE | NEEDKEY | KEY) if response => self.on_retry(now, unix_ms, from, i, &text, dir),
            _ => None, // 包括 PUNCH
        };
    }

    /// 收集一条消息的符号，凑齐时返回内容、见过的符号号和收到的字节数。
    fn gather(&mut self, now: f64, from: A, nok: usize, response: bool, s: &Symbol, len: usize) -> Option<(Vec<u8>, Seen, usize)> {
        let same = |p: &Pending<A>| p.from == from && p.number == s.number && p.nok == nok && p.response == response && p.joint.fits(s);
        let i = self.pending.iter().position(same).unwrap_or_else(|| {
            // 满了就挤掉最久没有动静的，先从同一来源里挑。正常的一条消息几毫秒内就能收齐。
            let list = &self.pending;
            let each = list.iter().filter(|p| p.from == from).count() >= JOINTS_EACH;
            if each || list.len() >= JOINTS {
                let candidates = (0..list.len()).filter(|&i| !each || list[i].from == from);
                if let Some(old) = candidates.min_by_key(|&i| list[i].order) {
                    self.pending.swap_remove(old);
                }
            }
            self.pending.push(Pending { from, nok, response, number: s.number, joint: Joint::new(s), rx: 0, order: 0, until: 0.0 });
            self.pending.len() - 1
        });
        let p = &mut self.pending[i];
        p.rx += len;
        p.until = now + JOINT_LIFE;
        self.order += 1;
        p.order = self.order;
        let text = p.joint.add(s)?;
        let p = self.pending.swap_remove(i);
        Some((text, p.joint.seen, p.rx))
    }

    /// 记下应答并发出第一批符号。
    fn answer(&mut self, now: f64, o: &Origin<A>, digest: Option<[u8; 32]>, route: Route, text: Vec<u8>) {
        let send = Sender::new(route, o.number, true, text);
        let owed = send.k() + 1 + o.seen.gaps() as usize;
        let mut a = Answer { from: o.from, digest, send, seen: o.seen, rx: o.rx, tx: 0, owed, last: now, until: now + ANSWER_LIFE };
        a.flush(&mut self.out);
        // 给出公钥的应答另有限额，免得大量索取把别人的 M2 挤掉。
        let mut keys = self.answers.iter().enumerate().filter(|x| x.1.digest.is_none()).map(|x| x.0);
        let first = keys.next();
        if a.digest.is_none() && keys.count() + 1 >= ANSWERS / 4 {
            self.answers.remove(first.unwrap_or(0));
        } else if self.answers.len() >= ANSWERS {
            self.answers.pop_front();
        }
        self.answers.push_back(a);
    }

    /// 给出本机的公钥。请求者自报的编号和时间戳无从核实，只用来拦下从前录制的请求。
    fn on_getkey(&mut self, now: f64, o: Origin<A>, text: &[u8], dir: &impl Directory) -> Option<()> {
        let mut r = Reader(&text[1..]);
        let (id, time) = (NodeId(*r.take()?), r.u64()?);
        if time <= dir.peer(&id, &o.nok)?.last_time {
            return None;
        }
        let text = [&[KEY][..], self.id.kem_public(), self.id.dsa_public()].concat();
        self.answer(now, &o, None, Route::blind(&o.nok), text);
        None
    }

    /// 响应方：处理 M1。
    fn on_m1(&mut self, now: f64, unix_ms: u64, o: Origin<A>, text: &[u8], dir: &impl Directory) -> Option<()> {
        let (cookie, body) = text.get(2..)?.split_at_checked(text[1] as usize)?;
        let (ct_s, c1) = body.split_first_chunk::<{ kem::CIPHERTEXT }>()?;
        let digest = hash(&[body]);
        if let Some(a) = self.answers.iter().find(|a| a.digest == Some(digest) && a.send.number() == o.number && a.send.route().nok == o.nok) {
            let (route, reply) = (a.send.route().clone(), a.send.text().to_vec());
            self.answer(now, &o, Some(digest), route, reply);
            return None;
        }
        match self.load.admit(now, o.from, || check_cookie(&self.cookie, now, o.from, cookie)) {
            Admit::Yes => {}
            Admit::Drop => return None,
            Admit::AskCookie => {
                // 不记录：每次都现算，占不了内存。M1 比它长得多，不会超过 3 倍。
                let text = [&[COOKIE][..], &make_cookie(&self.cookie, slot(now), o.from)].concat();
                let mut send = Sender::new(Route::blind(&o.nok), o.number, true, text);
                for _ in 0..send.k() + 1 {
                    let piece = send.next()?;
                    push(&mut self.out, To::Addr(o.from), piece);
                }
                return None;
            }
        }

        let h0 = first_hash(&self.network, self.id.kem_public());
        let (chain, k1, h1) = first_keys(&h0, &self.id.decap(ct_s), ct_s);
        let mut plain = c1.to_vec();
        let n = Aead::new(self.cipher, &k1.0).open(&[0; 12], &h1, &mut plain)?;
        let mut r = Reader(&plain[..n]);
        let epk = r.take::<{ kem::PUBLIC }>()?;
        let id = NodeId(*r.take()?);
        let (time, index, boot, known) = (r.u64()?, r.index()?, r.u64()?, r.u64()?);
        let epochs = r.epochs()?;
        let flags = r.u32()?;
        let attached = if flags & FLAG_KEY != 0 { Some(r.take::<{ kem::PUBLIC }>()?) } else { None };
        let peer = dir.peer(&id, &o.nok).filter(|_| id != self.id.id())?;
        // 时间戳没有前进：旧的 M1 被重放。上层只记录确认过的，冒充者无法用很大的时间戳锁住对端。
        if time <= peer.last_time {
            return None;
        }
        // 自己的握手即使已经完成也算：对方的 M1 可能是在收到我们的之前发出的。
        if self.id.id() > id && self.offered.iter().any(|(peer, at)| *peer == id && now - at < PRECEDENCE) {
            return None; // 对方会应答我们的 M1；万一不行，它稍后重发的 M1 仍可成功
        }
        let route = Route { nok: o.nok.clone(), to: id, cipher: cipher_of(flags) };
        let pk = match (&peer.kem, attached) {
            (Some(k), _) => &**k,
            (None, Some(k)) if peer.kem_hash.map_or(peer.open, |h| h == hash(&[k])) => k,
            (None, Some(_)) => return None,
            (None, None) => {
                self.answer(now, &o, Some(digest), route, vec![NEEDKEY]);
                return None;
            }
        };

        let (ct_e, ss2) = self.id.encap(epk)?;
        let (ct_i, ss3) = self.id.encap(pk)?;
        let link = peer.link.filter(|l| l.boot == known && l.peer_boot == boot && resumable(l.epochs) && resumable(epochs));
        let (resumed, own_boot) = (link.is_some(), link.map_or_else(new_boot, |l| l.boot));
        let start = link.map_or([[0; 2]; 2], |l| [l.epochs, epochs]);
        let local = self.free_index(dir)?;
        let h2 = second_hash(&h0, ct_s, c1, pk, &ct_e, &ct_i);
        let (chain, k2) = second_keys(&chain, &ss2, &ss3, peer.psk.as_ref(), &h2);

        let mut plain = index_bytes(local).to_vec();
        plain.extend(self.tick(unix_ms).to_be_bytes());
        plain.extend(own_boot.to_be_bytes());
        plain.extend(start[0].iter().flat_map(|e| e.to_be_bytes()));
        plain.extend((if resumed { FLAG_RESUMED } else { 0 } | flag_of(self.cipher)).to_be_bytes());
        let mut text = [&[M2][..], &ct_e, &ct_i].concat();
        seal_append(route.cipher, &k2, &h2, &plain, &mut text);

        if let Some(a) = self.attempts.iter_mut().find(|a| a.peer == id && !a.yielded) {
            // 给对方的握手让路。只让一次，否则冒充者可以让我们永远不重发。
            a.yielded = true;
            a.next = a.next.max(now + PRECEDENCE);
        }
        let session = Session::new(Setup {
            chain: &chain,
            h2: &h2,
            initiator: false,
            local,
            remote: index,
            peer: id,
            cipher: route.cipher,
            own: self.cipher,
            start,
            nok: &o.nok,
            now,
        });
        self.events.push_back(Event::Established(Box::new(Established {
            number: o.number,
            session,
            initiator: false,
            peer: id,
            peer_kem: Box::new(*pk),
            h2,
            nok: o.nok.clone(),
            from: o.from,
            resumed,
            boot: own_boot,
            peer_boot: boot,
            peer_time: time,
            rtt: None,
        })));
        self.answer(now, &o, Some(digest), route, text);
        None
    }

    /// 发起方：处理 M2。
    fn on_m2(&mut self, now: f64, from: A, i: usize, text: &[u8], dir: &impl Directory) -> Option<()> {
        let a = &mut self.attempts[i];
        let offer = a.offer.as_ref()?;
        let (ct_e, rest) = text[1..].split_first_chunk::<{ kem::CIPHERTEXT }>()?;
        let (ct_i, c2) = rest.split_first_chunk::<{ kem::CIPHERTEXT }>()?;
        if a.forged.len() >= FORGED || a.forged.iter().filter(|x| **x == from).count() >= FORGED_EACH {
            return None;
        }
        let Some(peer) = dir.peer(&a.peer, &a.send.route().nok) else {
            // 途中被移出了名单。
            (a.deadline, a.next) = (now, now);
            return None;
        };
        let (ct_s, c1) = a.send.text()[offer.body..].split_at(kem::CIPHERTEXT);
        let h2 = second_hash(&offer.h0, ct_s, c1, self.id.kem_public(), ct_e, ct_i);
        let (chain, k2) = second_keys(&offer.chain, &offer.secret.decap(ct_e), &self.id.decap(ct_i), peer.psk.as_ref(), &h2);
        let mut plain = c2.to_vec();
        let Some(n) = Aead::new(self.cipher, &k2.0).open(&[0; 12], &h2, &mut plain) else {
            // 别的成员伪造的，例如路上的中继。不能因此放弃，继续等真的。
            a.forged.push(from);
            return None;
        };
        // 对方已经证明了身份，握手到此有了结果。
        let a = self.attempts.swap_remove(i);
        let failed = Event::Failed { number: a.handle, peer: a.peer };
        let id = a.peer;
        let done = establish(a, now, from, self.cipher, &plain[..n], peer.link, &chain, h2);
        // 对方应答之后就不再重发自己的 M1，还在路上的几个往返之内必到。此后来的多半是它刚重启，不能再挡。
        // 这条规则只管两边同时发起时用哪个会话，与安全无关：重放仍由时间戳挡住。
        if let Some(rtt) = done.as_ref().and_then(|e| e.rtt) {
            let end = now + (5.0 * rtt).clamp(0.3, PRECEDENCE);
            self.offered.iter_mut().filter(|o| o.0 == id).for_each(|o| o.1 = o.1.min(end - PRECEDENCE));
        }
        self.events.push_back(done.map_or(failed, |e| Event::Established(Box::new(e))));
        None
    }

    /// 发起方：对方要 cookie、要公钥，或者给了公钥。重新生成请求，换一个线上的握手号，
    /// 否则新旧两条消息的符号会混在一起。
    fn on_retry(&mut self, now: f64, unix_ms: u64, from: A, i: usize, text: &[u8], dir: &impl Directory) -> Option<()> {
        let a = &mut self.attempts[i];
        if a.rebuilds >= REBUILDS || a.offer.is_some() == (text[0] == KEY) {
            return None;
        }
        match text[0] {
            COOKIE => {
                a.cookie = Some(text[1..].try_into().ok()?);
                a.via = Some(from);
            }
            NEEDKEY if !a.attach => {
                a.attach = true;
                self.events.push_back(Event::NeedKey { number: a.handle, peer: a.peer });
            }
            KEY => {
                let (kem, dsa) = text[1..].split_first_chunk::<{ kem::PUBLIC }>()?;
                let (kem, dsa) = (Box::new(*kem), Box::new(dsa.try_into().ok()?));
                if NodeId::of(&kem, &dsa) != a.peer {
                    return None;
                }
                a.kem = Some(kem.clone());
                self.events.push_back(Event::PeerKey { number: a.handle, peer: a.peer, kem, dsa });
            }
            _ => return None,
        }
        let mut a = self.attempts.swap_remove(i);
        a.rebuilds += 1;
        a.round = 0;
        let number = self.free_number();
        let ok = dir.peer(&a.peer, &a.send.route().nok).is_some_and(|p| self.offer(&mut a, number, now, unix_ms, &p, dir));
        self.launch(a, ok, now);
        None
    }

    /// 生成 M1。公钥不合法或没有空闲索引时返回 false。
    fn offer(&mut self, a: &mut Attempt<A>, number: u32, now: f64, unix_ms: u64, peer: &Peer, dir: &impl Directory) -> bool {
        let Some(pk) = a.kem.as_deref() else { return false };
        let Some((ct_s, ss1)) = self.id.encap(pk) else { return false };
        let Some(index) = self.free_index(dir) else { return false };
        let route = a.send.route().clone();
        let h0 = first_hash(&self.network, pk);
        let (chain, k1, h1) = first_keys(&h0, &ss1, &ct_s);
        let (secret, epk) = self.id.ephemeral();
        // 包号快用完的链路不再接续：不报已知的启动号，对方就会要求重新开始。
        let link = peer.link.filter(|l| resumable(l.epochs));
        let boot = peer.link.map_or_else(new_boot, |l| l.boot);

        let mut plain = epk.to_vec();
        plain.extend(self.id.id().0);
        plain.extend(self.tick(unix_ms).to_be_bytes());
        plain.extend(index_bytes(index));
        plain.extend(boot.to_be_bytes());
        plain.extend(link.map_or(0, |l| l.peer_boot).to_be_bytes());
        plain.extend(link.map_or([0; 2], |l| l.epochs).iter().flat_map(|e| e.to_be_bytes()));
        plain.extend((if a.attach { FLAG_KEY } else { 0 } | flag_of(self.cipher)).to_be_bytes());
        if a.attach {
            plain.extend(self.id.kem_public());
        }
        let cookie = a.cookie.as_ref().map_or(&[][..], |c| c);
        let mut text = [&[M1, cookie.len() as u8], cookie, &ct_s].concat();
        seal_append(route.cipher, &k1, &h1, &plain, &mut text);

        if a.offer.is_none() {
            self.offered.retain(|(_, at)| now - at < PRECEDENCE);
            self.offered.push((a.peer, now));
        }
        a.offer = Some(Offer { secret, h0, chain, body: 2 + cookie.len(), index, boot, link });
        a.send = Sender::new(route, number, false, text);
        true
    }
    /// 发出请求的第一轮，或者报告失败。
    fn launch(&mut self, mut a: Attempt<A>, ok: bool, now: f64) {
        if ok {
            a.clean = Some(now);
            a.round(a.redundancy, now, &mut self.out);
            self.attempts.push(a);
        } else {
            self.events.push_back(Event::Failed { number: a.handle, peer: a.peer });
        }
    }
    fn tick(&mut self, unix_ms: u64) -> u64 {
        self.clock = unix_ms.max(self.clock + 1);
        self.clock
    }
    fn free_number(&self) -> u32 {
        loop {
            let n = random_below(1 << 24) as u32;
            if self.attempts.iter().all(|a| a.handle != n && a.send.number() != n) {
                return n;
            }
        }
    }
    fn free_index(&self, dir: &impl Directory) -> Option<u32> {
        // 索引有八百万个，试几次就能找到；上层始终回答占用时不能死循环。
        (0..64).map(|_| 1 + random_below(INDEX_LIMIT as u64 - 1) as u32).find(|&i| !self.index_used(i) && dir.index_free(i))
    }
}

/// 发起方：由 c2 的明文建立会话。link 是上层现有的链路。
#[allow(clippy::too_many_arguments)]
fn establish<A>(a: Attempt<A>, now: f64, from: A, own: Cipher, plain: &[u8], link: Option<LinkState>, chain: &Key, h2: [u8; 32]) -> Option<Established<A>> {
    let offer = a.offer?;
    let mut r = Reader(plain);
    let (index, time, peer_boot, epochs, flags) = (r.index()?, r.u64()?, r.u64()?, r.epochs()?, r.u32()?);
    let resumed = flags & FLAG_RESUMED != 0;
    let mut start = [[0; 2]; 2];
    if resumed {
        // 接续要求链路仍是发出 M1 时的那一条，并且包号没有走得太远：对端只接受超前一个纪元的包。
        let l = offer.link.filter(|l| l.peer_boot == peer_boot && resumable(epochs))?;
        let near = |x: &LinkState| x.epochs.iter().zip(l.epochs).all(|(now, start)| *now <= start + 1);
        link.filter(|x| x.boot == l.boot && x.peer_boot == l.peer_boot && near(x))?;
        start = [l.epochs, epochs];
    }
    let nok = a.send.route().nok.clone();
    let session = Session::new(Setup {
        chain,
        h2: &h2,
        initiator: true,
        local: offer.index,
        remote: index,
        peer: a.peer,
        cipher: cipher_of(flags),
        own,
        start,
        nok: &nok,
        now,
    });
    Some(Established {
        number: a.handle,
        session,
        initiator: true,
        peer: a.peer,
        peer_kem: a.kem?,
        h2,
        nok,
        from,
        resumed,
        boot: offer.boot,
        peer_boot,
        peer_time: time,
        rtt: a.clean.map(|t| now - t),
    })
}

impl<A: Copy> Attempt<A> {
    /// 发一轮 k + extra 个新符号，并定下次重发的时刻：指数退避，±50% 抖动。
    fn round(&mut self, extra: usize, now: f64, out: &mut VecDeque<Out<A>>) {
        self.forged.clear();
        let to = self.via.take().map_or(To::All(self.handle), To::Addr);
        for _ in 0..self.send.k() + extra {
            if let Some(piece) = self.send.next() {
                push(out, to, piece);
            }
        }
        self.next = now + (self.base * 2f64.powi(self.round)).min(BACKOFF_MAX) * rand_range(0.5, 1.5);
        self.round += 1;
    }
}

impl<A: Copy> Answer<A> {
    /// 发出欠着的符号，直到发出的字节数可能超过收到的 3 倍。
    fn flush(&mut self, out: &mut VecDeque<Out<A>>) {
        while self.owed > 0 && self.tx + self.send.largest() <= 3 * self.rx {
            let Some(piece) = self.send.next() else { return };
            self.owed -= 1;
            self.tx += self.send.largest();
            push(out, To::Addr(self.from), piece);
        }
    }
}

fn push<A>(out: &mut VecDeque<Out<A>>, to: To<A>, piece: Piece) {
    if out.len() < QUEUE {
        out.push_back(Out { to, piece });
    }
}

// 密钥推导，见 design.md 5.2。

fn first_hash(network: &NetworkId, pk_r: &kem::Public) -> [u8; 32] {
    hash(&[b"WWG/1 ML-KEM-768 SHA3-256", &network.0, pk_r])
}
/// ck1、k1，以及 c1 的附加数据。
fn first_keys(h0: &[u8; 32], ss1: &Key, ct_s: &[u8]) -> (Key, Key, [u8; 32]) {
    let chain = Key(kdf(h0, "ck1", &[&ss1.0]));
    let h1 = hash(&[h0, ct_s]);
    let k1 = Key(kdf(&chain.0, "m1", &[&h1]));
    (chain, k1, h1)
}
/// 握手散列：双方的公钥和全部密文都在里面。
fn second_hash(h0: &[u8; 32], ct_s: &[u8], c1: &[u8], pk_i: &[u8], ct_e: &[u8], ct_i: &[u8]) -> [u8; 32] {
    hash(&[h0, ct_s, c1, pk_i, ct_e, ct_i])
}
/// ck2、k2。
fn second_keys(chain: &Key, ss2: &Key, ss3: &Key, psk: Option<&Key>, h2: &[u8; 32]) -> (Key, Key) {
    let psk = psk.map_or(&[][..], |k| &k.0);
    let chain = Key(kdf(&chain.0, "ck2", &[&ss2.0, &ss3.0, psk]));
    let k2 = Key(kdf(&chain.0, "m2", &[h2]));
    (chain, k2)
}
/// 每把密钥只用一次，所以 Nonce 固定为零。
fn seal_append(cipher: Cipher, key: &Key, aad: &[u8], plain: &[u8], out: &mut Vec<u8>) {
    let at = out.len();
    out.resize(at + plain.len() + TAG, 0);
    Aead::new(cipher, &key.0).seal(&[0; 12], aad, plain, &mut out[at..]);
}

fn cipher_of(flags: u32) -> Cipher {
    if flags & FLAG_CHACHA != 0 { Cipher::ChaCha } else { Cipher::Aes }
}
fn flag_of(cipher: Cipher) -> u32 {
    if cipher == Cipher::ChaCha { FLAG_CHACHA } else { 0 }
}
fn index_bytes(index: u32) -> [u8; 3] {
    let b = index.to_be_bytes();
    [b[1], b[2], b[3]]
}
fn resumable(epochs: [u32; 2]) -> bool {
    epochs.iter().all(|&e| e < EPOCH_LAST)
}
/// 0 留给“没有”。
fn new_boot() -> u64 {
    random_u64().max(1)
}

/// cookie 每分钟换一次，上一分钟的仍有效。
fn slot(now: f64) -> u64 {
    (now / 60.0) as u64
}
fn make_cookie<A: Hash>(key: &Key, slot: u64, from: A) -> [u8; 16] {
    /// 把地址按它自己的 Hash 实现展开成字节。
    struct Bytes(Vec<u8>);
    impl Hasher for Bytes {
        fn write(&mut self, b: &[u8]) {
            self.0.extend_from_slice(b);
        }
        fn finish(&self) -> u64 {
            0
        }
    }
    let mut b = Bytes(vec![]);
    from.hash(&mut b);
    *kdf(&key.0, "cookie", &[&b.0, &slot.to_be_bytes()]).first_chunk().expect("输出长 32 字节")
}
fn check_cookie<A: Copy + Hash>(key: &Key, now: f64, from: A, cookie: &[u8]) -> bool {
    let t = slot(now);
    // cookie 只证明地址能收到包，逐字节比较的时间差不构成威胁。
    cookie == make_cookie(key, t, from) || (t > 0 && cookie == make_cookie(key, t - 1, from))
}

/// 从明文里依次取出各项。
struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take<const N: usize>(&mut self) -> Option<&'a [u8; N]> {
        let (x, rest) = self.0.split_first_chunk()?;
        self.0 = rest;
        Some(x)
    }
    fn u32(&mut self) -> Option<u32> {
        self.take().map(|b| u32::from_be_bytes(*b))
    }
    fn u64(&mut self) -> Option<u64> {
        self.take().map(|b| u64::from_be_bytes(*b))
    }
    fn index(&mut self) -> Option<u32> {
        let [a, b, c] = *self.take()?;
        Some(u32::from_be_bytes([0, a, b, c])).filter(|i| (1..INDEX_LIMIT).contains(i))
    }
    fn epochs(&mut self) -> Option<[u32; 2]> {
        Some([self.u32()?, self.u32()?])
    }
}

#[cfg(test)]
mod tests;
