//! 中继。电路由两个半条组成，两端各向中继请求自己的一半，两半都在时中继才转发：
//!
//! ```text
//! 客 → 中继   Request{电路 = 客户端收包用的索引, 节点 = 对方}
//! 中继 → 客   Opened{电路 = 客户端发包用的索引, 节点 = 对方}
//! 中继 → 对方 Incoming{0, 节点 = 请求者}         对方随即也发 Request
//! 双向        Close{发送者发包用的索引, 节点}，Refused{0, 节点}
//! ```
//!
//! 转发的包 = 中继头 8 B（索引 23 位 | 0 | 计数 40 位，按收件人加掩码，与内层的头用同一个分组的另一半）+ 原数据报。
//! 中继看不到内容。
use crate::chan::Chan;
use crate::table::{FastMap, PeerId, Slot, Table, Via};
use std::collections::HashMap;
use std::net::SocketAddr;
use wwg_base::Buf;
use wwg_carrier::{SockId, Tx};
use wwg_crypto::{Cipher, HEAD, Key, Mask, NodeId, TAG, kdf, relay_head};
use wwg_proto::wire::{Control, RelayOp};

/// 本机经中继到某对端的一条电路。
pub struct Circuit {
    pub relay: PeerId,
    pub peer: PeerId,
    /// 中继那边的索引，0 为还没有开通。
    pub remote: u32,
    /// 中继现在的地址。
    pub sock: SockId,
    pub to: SocketAddr,
    pub mask: Mask,
    count: u64,
    /// 下次重新请求的时刻和已请求的次数。
    pub next: f64,
    pub tries: u32,
}
impl Circuit {
    pub fn new(relay: PeerId, peer: PeerId, id: &NodeId, cipher: Cipher, nok: &Key) -> Circuit {
        let to = (std::net::Ipv4Addr::UNSPECIFIED, 0).into();
        Circuit { relay, peer, remote: 0, sock: 0, to, mask: mask(id, cipher, nok), count: 0, next: 0.0, tries: 0 }
    }
    /// 中继头。inner 是加密好的内层数据报。
    #[inline]
    pub fn head(&mut self, inner: &[u8]) -> [u8; HEAD] {
        self.count += 1;
        relay_head(&self.mask, self.remote, self.count, inner.last_chunk().expect("内层数据报至少 24 字节"))
    }
}
pub fn mask(id: &NodeId, cipher: Cipher, nok: &Key) -> Mask {
    Mask::new(cipher, &kdf(&nok.0, "hp", &[&id.0]))
}

/// 按本机的收包索引存放。
#[derive(Default)]
pub struct Circuits(FastMap<u32, Circuit>);
impl Circuits {
    pub fn get(&self, i: u32) -> Option<&Circuit> {
        self.0.get(&i)
    }
    #[inline]
    pub fn get_mut(&mut self, i: u32) -> Option<&mut Circuit> {
        self.0.get_mut(&i).filter(|c| c.remote != 0)
    }
    pub fn any_mut(&mut self, i: u32) -> Option<&mut Circuit> {
        self.0.get_mut(&i)
    }
    pub fn insert(&mut self, i: u32, c: Circuit) {
        self.0.insert(i, c);
    }
    pub fn remove(&mut self, i: u32) -> Option<Circuit> {
        self.0.remove(&i)
    }
    pub fn iter(&self) -> impl Iterator<Item = (u32, &Circuit)> {
        self.0.iter().map(|x| (*x.0, x.1))
    }
    pub fn iter_mut(&mut self) -> impl Iterator<Item = (u32, &mut Circuit)> {
        self.0.iter_mut().map(|x| (*x.0, x.1))
    }
    /// 已有的到 peer、经 relay 的电路。
    pub fn find(&self, relay: PeerId, peer: PeerId) -> Option<u32> {
        self.iter().find(|x| x.1.relay == relay && x.1.peer == peer).map(|x| x.0)
    }
    /// NOK 换了，发给这个中继的包要用新的掩码。
    pub fn set_mask(&mut self, relay: PeerId, new: impl Fn() -> Mask) {
        for c in self.0.values_mut().filter(|c| c.relay == relay) {
            c.mask = new();
        }
    }
    /// 到中继的路径可能变了。变了时返回原来的套接字，以及是否有还没开通的电路要立即重新请求。
    pub fn moved(&mut self, relay: PeerId, sock: SockId, to: SocketAddr) -> Option<(SockId, bool)> {
        let mut out = None;
        for c in self.0.values_mut().filter(|c| c.relay == relay && (c.sock, c.to) != (sock, to)) {
            let x = out.get_or_insert((c.sock, false));
            (c.sock, c.to) = (sock, to);
            if c.remote == 0 {
                (c.next, x.1) = (0.0, true);
            }
        }
        out
    }
}

/// 半条电路：owner 发往 target 的方向。
struct Half {
    owner: PeerId,
    target: NodeId,
    /// owner 收包用的索引。
    to: u32,
    /// 另外半条，0 为还没有。
    other: u32,
    count: u64,
    used: f64,
    /// 上次提醒对方的时刻。
    told: f64,
    /// owner 最近从哪里把包送进来，以及时刻。它总是走自己验证过的路，回程也走这条：
    /// 中继自己很少有东西要它确认，等中继发现原来那条不通，可能已经过了很久。
    from: Option<(Via, f64)>,
}
/// 这么久没有送包进来，就不再以它为准（秒）。
const RECENT: f64 = 5.0;

/// 闲置这么久就删除。
const LIFE: f64 = 600.0;
/// 每个成员最多这么多半条。
const EACH: usize = 4096;

/// 中继服务。
#[derive(Default)]
pub struct Relay {
    /// 是否为别人转发。
    pub on: bool,
    /// 每个成员的带宽上限，字节每秒，0 为不限。
    pub quota: f64,
    halves: FastMap<u32, Half>,
    pairs: HashMap<(PeerId, NodeId), u32>,
    /// 各成员的令牌桶：余量、上次时刻。
    buckets: FastMap<PeerId, (f64, f64)>,
    swept: f64,
    pub packets: u64,
    pub bytes: u64,
    pub dropped: u64,
}

impl Relay {
    /// 处理成员发来的 RELAY 请求，回复放进 say。
    #[allow(clippy::too_many_arguments)]
    pub fn on_request(
        &mut self,
        now: f64,
        from: PeerId,
        op: RelayOp,
        circuit: u32,
        node: NodeId,
        table: &mut Table,
        used: impl Fn(u32) -> bool,
        mut say: impl FnMut(PeerId, Control<'static>),
    ) {
        let Some(me) = table.get(from).map(|p| p.id) else { return };
        match op {
            // 只在成员之间转发；等待批准的来客也有会话，但不算。
            RelayOp::Request if self.on && table.get(from).is_some_and(|p| p.known()) => {
                let target = table.find(&node).filter(|&t| t != from && table.get(t).is_some_and(|p| p.chan.is_some() && p.known()));
                if target.is_none() || circuit == 0 || (!self.pairs.contains_key(&(from, node)) && self.pairs.keys().filter(|k| k.0 == from).count() >= EACH) {
                    return say(from, relay(RelayOp::Refused, 0, node));
                }
                let target = target.unwrap();
                let index = match self.pairs.get(&(from, node)) {
                    Some(&i) => i,
                    None => {
                        let i = table.new_index(used);
                        table.index.insert(i, Slot::Half);
                        self.pairs.insert((from, node), i);
                        i
                    }
                };
                let other = self.pairs.get(&(target, me)).copied().unwrap_or(0);
                self.halves.insert(index, Half { owner: from, target: node, to: circuit, other, count: 0, used: now, told: now, from: None });
                if let Some(h) = self.halves.get_mut(&other) {
                    h.other = index;
                } else {
                    say(target, relay(RelayOp::Incoming, 0, me));
                }
                say(from, relay(RelayOp::Opened, index, node));
            }
            RelayOp::Request => say(from, relay(RelayOp::Refused, 0, node)),
            RelayOp::Close if self.halves.get(&circuit).is_some_and(|h| h.owner == from) => {
                let other = self.halves[&circuit].other;
                self.remove(circuit, table);
                if let Some(h) = self.halves.get(&other) {
                    say(h.owner, relay(RelayOp::Close, 0, me));
                }
            }
            _ => {}
        }
    }
    fn remove(&mut self, index: u32, table: &mut Table) {
        let Some(h) = self.halves.remove(&index) else { return };
        table.index.remove(&index);
        self.pairs.remove(&(h.owner, h.target));
        if let Some(o) = self.halves.get_mut(&h.other) {
            o.other = 0;
        }
    }
    /// 不再为别人转发：拆掉全部电路，并告诉各自的主人。
    pub fn stop(&mut self, table: &mut Table, mut say: impl FnMut(PeerId, Control<'static>)) {
        self.on = false;
        for i in self.halves.keys().copied().collect::<Vec<_>>() {
            if let Some(h) = self.halves.get(&i) {
                say(h.owner, relay(RelayOp::Close, 0, h.target));
            }
            self.remove(i, table);
        }
    }
    /// 成员断开，或不再是成员。
    pub fn forget(&mut self, p: PeerId, table: &mut Table) {
        let gone: Vec<u32> = self.halves.iter().filter(|x| x.1.owner == p).map(|x| *x.0).collect();
        for i in gone {
            self.remove(i, table);
        }
        self.buckets.remove(&p);
    }

    /// 转发一个包：datagram 含中继头。来源必须是这半条电路主人的已知地址。
    #[allow(clippy::too_many_arguments)]
    pub fn forward(
        &mut self,
        now: f64,
        index: u32,
        via: &Via,
        datagram: &mut Buf,
        len: usize,
        table: &mut Table,
        tx: &mut Tx,
        mut say: impl FnMut(PeerId, Control<'static>),
    ) {
        let Some(h) = self.halves.get_mut(&index) else { return };
        let owner = h.owner;
        if len < HEAD + 24 || !table.get(owner).and_then(|p| p.chan.as_ref()).is_some_and(|c| c.by_via.contains_key(via)) {
            self.dropped += 1;
            return;
        }
        (h.used, h.from) = (now, Some((*via, now)));
        if h.other == 0 {
            // 对方还没有来开它那一半，提醒它。
            if now - h.told > 0.5 {
                h.told = now;
                let (target, me) = (h.target, table.get(owner).map(|p| p.id));
                if let (Some(t), Some(me)) = (table.find(&target), me) {
                    say(t, relay(RelayOp::Incoming, 0, me));
                }
            }
            self.dropped += 1;
            return;
        }
        if self.quota > 0.0 {
            let b = self.buckets.entry(owner).or_insert((0.05 * self.quota, now));
            *b = ((b.0 + (now - b.1) * self.quota).min((0.05 * self.quota).max(3000.0)), now);
            if b.0 < len as f64 {
                self.dropped += 1;
                return;
            }
            b.0 -= len as f64;
        }
        let other = h.other;
        let Some(o) = self.halves.get_mut(&other) else { return };
        (o.used, o.count) = (now, o.count + 1);
        let (to, count, from) = (o.to, o.count, o.from);
        let Some(chan) = table.get(o.owner).and_then(|p| p.chan.as_deref()) else { return };
        let back = from.filter(|f| now - f.1 < RECENT && chan.by_via.contains_key(&f.0)).map(|f| f.0);
        let Some(out) = back.or_else(|| best(chan)) else { return };
        let data = &datagram.datagram(len)[HEAD..];
        if let Some(slot) = tx.slot(out.sock, out.to, 0, len) {
            let tag: &[u8; TAG] = data.last_chunk().expect("前面已经检查过长度");
            let Some(s) = chan.sessions.last() else { return };
            slot[..HEAD].copy_from_slice(&s.0.relay_head(to, count, tag));
            slot[HEAD..].copy_from_slice(data);
            self.packets += 1;
            self.bytes += len as u64;
        }
    }

    /// 删除闲置的电路。
    pub fn sweep(&mut self, now: f64, table: &mut Table) {
        if now - self.swept < 30.0 {
            return;
        }
        self.swept = now;
        let old: Vec<u32> = self.halves.iter().filter(|x| now - x.1.used > LIFE).map(|x| *x.0).collect();
        for i in old {
            self.remove(i, table);
        }
    }
    pub fn count(&self) -> usize {
        self.halves.len()
    }
}

/// 时延最低的直连路径。
pub fn best(c: &Chan) -> Option<Via> {
    let main = c.link.best().and_then(|i| c.routes.get(i as usize)?.as_ref());
    main.filter(|r| r.via.circuit == 0).or_else(|| c.iter().map(|x| x.1).find(|r| r.via.circuit == 0)).map(|r| r.via)
}

pub fn relay(op: RelayOp, circuit: u32, node: NodeId) -> Control<'static> {
    Control::Relay { op, circuit, node: node.0 }
}
