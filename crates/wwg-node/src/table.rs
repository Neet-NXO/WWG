//! 对端表与索引表。
use crate::chan::Chan;
use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};
use wwg_base::{Buf, Prefix};
use wwg_carrier::SockId;
use wwg_crypto::{Cipher, Directory, Established, Header, Key, LinkState, NodeId, kem};

pub type PeerId = u32;
/// 路由表里表示“没有谁能送到”，发往那里的立即告诉应用不可达。
pub const NOWHERE: PeerId = PeerId::MAX;
/// 本程序自己：替本机解析域名。
pub const DESK: PeerId = PeerId::MAX - 1;

/// 键都是本机选的随机数或本机可信的小整数，不必防碰撞攻击，用最快的散列。
#[derive(Default, Clone, Copy)]
pub struct Fast(u64);
impl Hasher for Fast {
    fn write(&mut self, b: &[u8]) {
        for c in b.chunks(8) {
            let mut x = [0; 8];
            x[..c.len()].copy_from_slice(c);
            self.write_u64(u64::from_le_bytes(x));
        }
    }
    fn write_u64(&mut self, x: u64) {
        self.0 = (self.0.rotate_left(5) ^ x).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    }
    fn write_u32(&mut self, x: u32) {
        self.write_u64(x as u64);
    }
    fn write_u16(&mut self, x: u16) {
        self.write_u64(x as u64);
    }
    fn write_u8(&mut self, x: u8) {
        self.write_u64(x as u64);
    }
    fn write_usize(&mut self, x: usize) {
        self.write_u64(x as u64);
    }
    fn finish(&self) -> u64 {
        self.0 ^ self.0 >> 32
    }
}
pub type FastMap<K, V> = HashMap<K, V, BuildHasherDefault<Fast>>;

/// 一个可以发包的去处。circuit 非 0 时经中继，是本机的电路号，另外两项没有意义。
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Via {
    pub sock: SockId,
    pub to: std::net::SocketAddr,
    pub circuit: u32,
}
impl Via {
    pub fn direct(sock: SockId, to: std::net::SocketAddr) -> Via {
        Via { sock, to, circuit: 0 }
    }
    pub fn relay(circuit: u32) -> Via {
        Via { sock: 0, to: (std::net::Ipv4Addr::UNSPECIFIED, 0).into(), circuit }
    }
}
impl std::fmt::Display for Via {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        if self.circuit != 0 { write!(f, "电路 {}", self.circuit) } else { write!(f, "{}（套接字 {}）", self.to, self.sock) }
    }
}

impl wwg_crypto::Source for Via {
    fn place(&self) -> u64 {
        if self.circuit != 0 {
            return self.circuit as u64;
        }
        match self.to.ip().to_canonical() {
            std::net::IpAddr::V4(a) => 1 << 32 | a.to_bits() as u64,
            std::net::IpAddr::V6(a) => (a.to_bits() >> 64) as u64,
        }
    }
}

/// 收到的索引属于谁。
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Slot {
    /// 与某对端的会话，包括还没有确认的。
    Peer(PeerId),
    /// 本机经某个中继的电路。
    Circuit,
    /// 本机作为中继，为别人转发的半条电路。
    Half,
}

/// 对方发起、还没有收到能解开的包的会话。在此之前不能认为对方就是它自称的节点，也不能动原有的链路。
pub struct Guest {
    pub est: Box<Established<Via>>,
    pub until: f64,
}

pub struct Peer {
    pub id: NodeId,
    pub name: String,
    pub cipher: Cipher,
    pub kem_hash: Option<[u8; 32]>,
    pub kem: Option<Box<kem::Public>>,
    /// 允许它使用的来源地址。
    pub nets: Vec<Prefix>,
    /// 核对它发来的包。换了会话也沿用，进行中的连接不受影响。
    pub guard: crate::guard::Guard,
    pub last_time: u64,
    pub guests: Vec<Guest>,
    pub chan: Option<Box<Chan>>,
    /// 没有会话时暂存的包。
    pub queue: Vec<Buf>,
    pub dial: Option<Box<crate::dial::Dial>>,
    /// 控制面告知的端点。
    pub ends: Vec<wwg_control::Endpoint>,
    /// 本机到它的中继电路。
    pub circuits: Vec<u32>,
    /// 一直保持连接：控制器、中继。
    pub keep: bool,
    /// 联系它时指定用哪把密钥，而不是第一把 NOK；attach 表示附上本机公钥。加入网络时用。
    pub door: Option<Key>,
    pub attach: bool,
    /// 最近得知的对方 NAT 情况，以及时刻。
    pub far: Option<(wwg_proto::nat::Nat, f64)>,
    /// 上次打洞没有成功：当时对方的 NAT 情况，失败的时刻，情况不变时何时再试。
    pub missed: Option<(wwg_proto::nat::Nat, f64, f64)>,
    /// 最近一次打洞依据的对方 NAT 情况。
    pub tried: Option<wwg_proto::nat::Nat>,
    /// 成员表上说它不在线。
    pub away: bool,
    /// 连续几次没有连上，决定隔多久再试。
    pub fails: u32,
    /// 有一阵没有回音，或者没有连上。有别的成员可以代替它时，就换一个。
    pub lost: bool,
    /// TAP 模式下属于它的 MAC，第一个是虚拟 MAC。
    pub macs: Vec<wwg_proto::l2::Mac>,
    /// 下次应当处理的时刻，以及它是否已经在本轮的处理列表里。
    pub wake: f64,
    /// 在唤醒队列里登记的时刻。
    pub queued: f64,
    pub touched: bool,
    /// 上次没有连上，到这时再试。
    pub redial: f64,
    /// 它还能要求本机发多久的测试负载。
    pub allowance: crate::test::Allowance,
}
impl Peer {
    /// 是成员，或者是本机自己要联系的控制器、中继；而不是等待批准、已被移除的来客。
    pub fn known(&self) -> bool {
        self.kem_hash.is_some() || self.keep
    }
    /// 只是有人自称这个编号来握过手，既不是成员，也没有得到证明。
    pub fn stranger(&self) -> bool {
        self.chan.is_none() && self.dial.is_none() && self.kem_hash.is_none() && !self.keep
    }
    pub fn new(id: NodeId, name: String, cipher: Cipher) -> Peer {
        Peer {
            id,
            name,
            cipher,
            kem_hash: None,
            kem: None,
            nets: vec![],
            guard: Default::default(),
            last_time: 0,
            guests: vec![],
            chan: None,
            queue: vec![],
            dial: None,
            ends: vec![],
            circuits: vec![],
            keep: false,
            door: None,
            attach: false,
            far: None,
            missed: None,
            tried: None,
            away: false,
            fails: 0,
            lost: false,
            macs: vec![wwg_proto::l2::virtual_mac(&id.0)],
            wake: f64::INFINITY,
            queued: f64::INFINITY,
            redial: 0.0,
            allowance: Default::default(),
            touched: false,
        }
    }
}

#[derive(Default)]
pub struct Table {
    pub peers: Vec<Option<Box<Peer>>>,
    pub ids: HashMap<NodeId, PeerId>,
    pub index: FastMap<u32, Slot>,
    /// TAP 模式下各 MAC 属于谁。
    pub macs: HashMap<wwg_proto::l2::Mac, PeerId>,
    /// 名单以外的节点可以用来联系本机的密钥：控制器的各张加入码。
    pub doors: Vec<Key>,
    /// 各节点用过的最大时间戳，从磁盘读来的。登记对端时取用。
    pub times: HashMap<NodeId, u64>,
    /// 没有记录的节点，时间戳至少要晚于它：很久以前录下的握手得不到应答。
    pub floor: u64,
    /// peers 里的空位。
    free: Vec<PeerId>,
}

impl Table {
    pub fn get(&self, p: PeerId) -> Option<&Peer> {
        self.peers.get(p as usize)?.as_deref()
    }
    pub fn get_mut(&mut self, p: PeerId) -> Option<&mut Peer> {
        self.peers.get_mut(p as usize)?.as_deref_mut()
    }
    pub fn find(&self, id: &NodeId) -> Option<PeerId> {
        self.ids.get(id).copied()
    }
    pub fn iter(&self) -> impl Iterator<Item = (PeerId, &Peer)> {
        self.peers.iter().enumerate().filter_map(|(i, p)| Some((i as PeerId, p.as_deref()?)))
    }
    /// 登记成员表里的一个成员。
    pub fn admit(&mut self, m: &wwg_control::Member) -> PeerId {
        let p = self.insert(m.id, &m.name, m.cipher);
        self.get_mut(p).expect("刚登记").kem_hash = Some(m.kem);
        p
    }
    /// 登记一个对端；已有的只更新名称和加密方式。
    pub fn insert(&mut self, id: NodeId, name: &str, cipher: Cipher) -> PeerId {
        if let Some(p) = self.find(&id) {
            let x = self.get_mut(p).expect("ids 与 peers 一致");
            (x.name, x.cipher) = (name.into(), cipher);
            return p;
        }
        let mut new = Peer::new(id, name.into(), cipher);
        new.last_time = self.time_of(&id);
        let new = Some(Box::new(new));
        let p = self.free.pop().unwrap_or(self.peers.len() as PeerId);
        match self.peers.get_mut(p as usize) {
            Some(x) => *x = new,
            None => self.peers.push(new),
        }
        self.ids.insert(id, p);
        self.macs.insert(wwg_proto::l2::virtual_mac(&id.0), p);
        p
    }
    fn time_of(&self, id: &NodeId) -> u64 {
        self.times.get(id).copied().unwrap_or(0).max(self.floor)
    }
    pub fn remove(&mut self, p: PeerId) -> Option<Box<Peer>> {
        let x = self.peers.get_mut(p as usize)?.take()?;
        if x.kem_hash.is_some() || self.times.contains_key(&x.id) {
            self.times.insert(x.id, x.last_time);
        }
        self.free.push(p);
        self.ids.remove(&x.id);
        let sessions = x.chan.iter().flat_map(|c| c.sessions.iter().map(|s| s.0.local));
        for i in sessions.chain(x.guests.iter().map(|g| g.est.session.local)) {
            self.index.remove(&i);
        }
        for m in &x.macs {
            if self.macs.get(m) == Some(&p) {
                self.macs.remove(m);
            }
        }
        Some(x)
    }
    /// 随机选一个没有用过的索引。
    pub fn new_index(&self, used: impl Fn(u32) -> bool) -> u32 {
        loop {
            let i = 1 + wwg_base::random_below((1 << 23) - 1) as u32;
            if !self.index.contains_key(&i) && !used(i) {
                return i;
            }
        }
    }
    /// 去掩码时判断：索引存在，包号合理。随机的垃圾绝大多数在这里就被挡下，不必做解密。
    #[inline]
    pub fn known(&self, h: &Header) -> bool {
        match *h {
            Header::Session { index, class, pn } => {
                let Some(Slot::Peer(p)) = self.index.get(&index) else { return false };
                self.get(*p).is_some_and(|x| {
                    let chan = x.chan.as_ref().is_some_and(|c| c.session(index).is_some_and(|s| s.expects(class, pn)) && c.replay.fresh(class, pn));
                    chan || x.guests.iter().any(|g| g.est.session.local == index && g.est.session.expects(class, pn))
                })
            }
            Header::Relay { circuit, .. } => matches!(self.index.get(&circuit), Some(Slot::Circuit | Slot::Half)),
            Header::Handshake { .. } => true,
        }
    }
}

impl Directory for Table {
    fn peer(&self, id: &NodeId, nok: &Key) -> Option<wwg_crypto::Peer> {
        let door = self.doors.contains(nok);
        let Some(p) = self.find(id) else {
            return door.then(|| wwg_crypto::Peer { open: true, last_time: self.time_of(id), ..Default::default() });
        };
        let x = self.get(p)?;
        let link = x.chan.as_ref().map(|c| LinkState { boot: c.boot, peer_boot: c.peer_boot, epochs: [0, 1].map(|k| (c.link.next_pn(k) >> 22) as u32) });
        let open = door && x.kem_hash.is_none() && !x.keep;
        Some(wwg_crypto::Peer { kem: x.kem.clone(), kem_hash: x.kem_hash, open, last_time: x.last_time, link, psk: None })
    }
    fn index_free(&self, index: u32) -> bool {
        !self.index.contains_key(&index)
    }
}
