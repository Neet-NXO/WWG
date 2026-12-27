//! 成员表：控制器签名，成员核对。记录在签名的表里，就等于持有成员证书。
use crate::Lpm;
use crate::codec::{b64, serde_text};
use crate::controller::tidy_name;
use crate::msg::{Exit, Loan, Part, Update};
use crate::sheet;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use wwg_base::Prefix;
use wwg_crypto::{Cipher, NetworkId, NodeId, hash, sign};

/// 成员数上限。
pub const MAX_MEMBERS: usize = 10_000;
/// 拆成几条发送时，每条里的记录约占这么多字节。
const PART: usize = crate::msg::MAX_NOTICE / 2;

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Mac(pub [u8; 6]);
impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d, e, g] = self.0;
        write!(f, "{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{g:02x}")
    }
}
impl fmt::Debug for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self}")
    }
}
impl FromStr for Mac {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        let bad = || format!("不是合法的 MAC 地址：{s}");
        let all: Result<Vec<u8>, _> = s.split([':', '-']).map(|x| u8::from_str_radix(x, 16)).collect();
        Ok(Mac(all.ok().and_then(|v| v.try_into().ok()).ok_or_else(bad)?))
    }
}
serde_text!(Mac);

/// 虚拟 MAC：由 NodeID 派生，置本地管理位，清组播位。salt 平时为 0，与别的成员冲突时由控制器加 1 再试。
pub fn derive_mac(id: &NodeId, salt: u32) -> Mac {
    let h = hash(&[b"mac", &id.0, &salt.to_be_bytes()]);
    Mac([h[0] & 0xFC | 2, h[1], h[2], h[3], h[4], h[5]])
}
/// 网络的 IPv6 网段：`fd` + 40 位网络散列 + 16 位子网号（目前为 0）。
pub fn net6(net: &NetworkId) -> Prefix {
    let h = hash(&[b"ip6", &net.0]);
    let mut a = [0; 16];
    a[0] = 0xFD;
    a[1..6].copy_from_slice(&h[..5]);
    Prefix::new(IpAddr::V6(a.into()), 64)
}
/// 成员的 IPv6 地址：网段 + 64 位节点散列。
pub fn derive_ip6(net: &NetworkId, id: &NodeId, salt: u32) -> Ipv6Addr {
    let h = hash(&[b"ip6", &id.0, &salt.to_be_bytes()]);
    let IpAddr::V6(p) = net6(net).addr else { unreachable!("上面用的就是 IPv6") };
    let mut a = p.octets();
    a[8..].copy_from_slice(&h[..8]);
    a.into()
}

/// 能否用作地址池：只能是私有网段，否则成员发往公网的包会被引进隧道。
pub(crate) fn private_pool(p: &Prefix) -> bool {
    const PRIVATE: [Prefix; 4] =
        [Prefix::v4([10, 0, 0, 0], 8), Prefix::v4([172, 16, 0, 0], 12), Prefix::v4([192, 168, 0, 0], 16), Prefix::v4([100, 64, 0, 0], 10)];
    p.len <= 30 && PRIVATE.iter().any(|x| x.covers(p))
}

fn no(b: &bool) -> bool {
    !b
}

/// 成员记录。`online` 只供参考，不计入散列。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Member {
    pub id: NodeId,
    pub name: String,
    /// KEM 公钥的散列。
    #[serde(with = "b64")]
    pub kem: [u8; 32],
    /// 没有启用 IPv4 时为空。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip4: Option<Ipv4Addr>,
    pub ip6: Ipv6Addr,
    pub mac: Mac,
    pub cipher: Cipher,
    /// 已批准的网段，不含默认路由。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<Prefix>,
    /// 已批准的出口。
    #[serde(default, skip_serializing_if = "Exit::none")]
    pub exit: Exit,
    #[serde(default, skip_serializing_if = "no")]
    pub relay: bool,
    /// 二层桥接：物理侧设备的地址，代答 ARP 时使用。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bridge: Vec<(IpAddr, Mac)>,
    /// 已批准借给别人用的地址。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lend: Vec<Prefix>,
    /// 正在借用的地址。同一个出借者的同一个地址，只会出现在一个成员的记录里。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub loans: Vec<Loan>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "no")]
    pub online: bool,
}
impl Member {
    pub fn addrs(&self) -> impl Iterator<Item = IpAddr> {
        self.ip4.map(IpAddr::V4).into_iter().chain([IpAddr::V6(self.ip6)])
    }
    /// 地址是该成员自己的，或在它已批准的网段内（不看出口）。
    ///
    /// 核对收到的内层包时，条件是 `表.lookup(来源) 含有该成员 || 该成员.owns(来源)`：
    /// 前一半顺带包括了正在使用的出口，并且不许出口冒用其他成员的地址。
    #[inline]
    pub fn owns(&self, a: IpAddr) -> bool {
        self.ip4.is_some_and(|x| a == x) || a == self.ip6 || self.routes.iter().any(|r| r.contains(a))
    }
    /// 固定的二进制编码：每个字段单独作为一部分，变长的列表逐项带上长度或类型。
    fn digest(&self) -> [u8; 32] {
        fn ip(b: &mut Vec<u8>, a: IpAddr) {
            match a {
                IpAddr::V4(a) => {
                    b.push(4);
                    b.extend(a.octets());
                }
                IpAddr::V6(a) => {
                    b.push(6);
                    b.extend(a.octets());
                }
            }
        }
        let (mut routes, mut bridge, mut tags, mut lend, mut loans) = (vec![], vec![], vec![], vec![], vec![]);
        for (list, out) in [(&self.routes, &mut routes), (&self.lend, &mut lend)] {
            for r in list {
                ip(out, r.addr);
                out.push(r.len);
            }
        }
        for l in &self.loans {
            ip(&mut loans, l.ip);
            loans.extend(l.via.0);
        }
        for (a, mac) in &self.bridge {
            ip(&mut bridge, *a);
            bridge.extend(mac.0);
        }
        for t in &self.tags {
            tags.extend((t.len() as u32).to_be_bytes());
            tags.extend(t.bytes());
        }
        let (ip4, ip6) = (self.ip4.map(|a| a.octets()), self.ip6.octets());
        let flags = [(self.cipher == Cipher::ChaCha) as u8, self.exit.v4 as u8, self.exit.v6 as u8, self.relay as u8];
        let mut parts: Vec<&[u8]> = vec![
            b"member",
            &self.id.0,
            self.name.as_bytes(),
            &self.kem,
            ip4.as_ref().map_or(&[], |a| &a[..]),
            &ip6,
            &self.mac.0,
            &flags,
            &routes,
            &bridge,
            &tags,
        ];
        // 多数成员没有这两项，此时的散列与没有这项功能的版本相同。
        if !(lend.is_empty() && loans.is_empty()) {
            parts.extend([&lend[..], &loans]);
        }
        hash(&parts)
    }
    /// 写成 JSON 后的大致长度，只会高估。
    fn weight(&self) -> usize {
        let lists = 60 * (self.routes.len() + self.lend.len()) + 80 * self.bridge.len() + 150 * self.loans.len();
        450 + 6 * self.name.len() + lists + self.tags.iter().map(|t| 6 * t.len() + 3).sum::<usize>()
    }
}

/// 成员表怎样变了。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    /// 新增，或记录有变。
    Set(NodeId),
    Gone(NodeId),
}
/// 更新没有被接受的原因。除 `Expired` 外都应当要求控制器重发全量。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reject {
    /// 版本不比现有的新。
    Stale,
    /// 不是在现有版本上改的。
    Gap,
    /// 签名不符。
    Forged,
    /// 有效期已过；多半是本机时间不对。
    Expired,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Map {
    net: NetworkId,
    version: u64,
    expires: u64,
    #[serde(with = "b64")]
    sig: Vec<u8>,
    /// 启用控制台之后，本机自己的一份；members 此时只是本机看得见的。为空时 members 是全部成员。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    own: Option<Own>,
    /// 按 id 排序。
    members: Vec<Member>,
    /// 各记录的散列，与 members 一一对应。
    #[serde(skip)]
    digests: Vec<[u8; 32]>,
}
/// 本机的视图和它在签名里的位置，见 [`Part`](crate::Part)。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Own {
    view: String,
    #[serde(with = "b64")]
    path: Vec<u8>,
}
impl Own {
    fn digest<'a>(&self, me: &NodeId, net: &NetworkId, version: u64, expires: u64, digests: impl Iterator<Item = &'a [u8; 32]>) -> [u8; 32] {
        digest_root(net, version, expires, &sheet::root_of(me, &sheet::records(digests), &self.view, &self.path))
    }
}
/// 启用控制台之后，签名的内容。
pub(crate) fn digest_root(net: &NetworkId, version: u64, expires: u64, root: &[u8; 32]) -> [u8; 32] {
    hash(&[b"sheets", &net.0, &version.to_be_bytes(), &expires.to_be_bytes(), root])
}
fn digest_all<'a>(net: &NetworkId, version: u64, expires: u64, digests: impl Iterator<Item = &'a [u8; 32]>) -> [u8; 32] {
    let (version, expires) = (version.to_be_bytes(), expires.to_be_bytes());
    let mut parts: Vec<&[u8]> = vec![b"map", &net.0, &version, &expires];
    parts.extend(digests.map(|d| &d[..]));
    hash(&parts)
}

pub(crate) fn online<'a>(members: impl ExactSizeIterator<Item = &'a Member>) -> Vec<u8> {
    let mut bits = vec![0; members.len().div_ceil(8)];
    for (i, m) in members.enumerate() {
        bits[i / 8] |= (m.online as u8) << (i % 8);
    }
    bits
}

impl Map {
    pub fn new(net: NetworkId) -> Map {
        Map { net, version: 0, expires: 0, sig: vec![], own: None, members: vec![], digests: vec![] }
    }
    pub fn net(&self) -> NetworkId {
        self.net
    }
    /// 0 表示还没有内容。
    pub fn version(&self) -> u64 {
        self.version
    }
    pub fn expires(&self) -> u64 {
        self.expires
    }
    /// 全部成员，按 id 排序。
    pub fn members(&self) -> &[Member] {
        &self.members
    }
    fn find(&self, id: &NodeId) -> Result<usize, usize> {
        self.members.binary_search_by(|m| m.id.cmp(id))
    }
    pub fn get(&self, id: &NodeId) -> Option<&Member> {
        self.find(id).ok().map(|i| &self.members[i])
    }

    pub(crate) fn digests(&self) -> &[[u8; 32]] {
        &self.digests
    }
    /// 控制台给本机的视图，成员用他们在表里的次序代替。没有控制台时为空。
    pub(crate) fn view(&self) -> Option<&str> {
        self.own.as_ref().map(|o| &o.view[..])
    }

    /// 从文件读入之后调用：重算散列，核对签名。me 是收下这张表的设备。
    pub fn verify(&mut self, dsa: &[u8], me: &NodeId) -> bool {
        self.digests = self.members.iter().map(Member::digest).collect();
        let signed = self.signed(me, self.version, self.expires, self.own.as_ref(), self.digests.iter());
        self.members.is_sorted_by(|a, b| a.id < b.id) && sign::verify(dsa, &signed, &self.sig)
    }
    fn signed<'a>(&self, me: &NodeId, version: u64, expires: u64, own: Option<&Own>, digests: impl Iterator<Item = &'a [u8; 32]>) -> [u8; 32] {
        match own {
            Some(o) => o.digest(me, &self.net, version, expires, digests),
            None => digest_all(&self.net, version, expires, digests),
        }
    }

    /// 应用一次更新（拆成几条的已经合并）。要么全部生效，要么原样不动。
    pub fn apply(&mut self, now: u64, mut u: Update, dsa: &[u8], me: &NodeId) -> Result<Vec<Change>, Reject> {
        if u.version <= self.version {
            return Err(Reject::Stale);
        }
        if u.base != 0 && u.base != self.version {
            return Err(Reject::Gap);
        }
        if u.expires <= now {
            return Err(Reject::Expired);
        }
        let old_view = || self.own.as_ref().filter(|_| u.base != 0).map(|o| o.view.clone());
        let own = match u.sheet.take() {
            Some(p) => Some(Own { view: p.view.or_else(old_view).ok_or(Reject::Gap)?, path: p.path }),
            None => None,
        };
        u.changed.sort_by_key(|m| m.id);
        if !u.changed.is_sorted_by(|a, b| a.id < b.id) {
            return Err(Reject::Forged);
        }
        let fresh: Vec<_> = u.changed.iter().map(Member::digest).collect();
        u.removed.sort();
        // 先只排出散列的次序，核对过签名再动成员表
        let keeps = |id: &NodeId| u.base != 0 && u.removed.binary_search(id).is_err() && u.changed.binary_search_by(|m| m.id.cmp(id)).is_err();
        let kept: Vec<bool> = self.members.iter().map(|m| keeps(&m.id)).collect();
        let old = self.members.iter().zip(&self.digests).zip(&kept).filter(|x| *x.1).map(|((m, d), _)| (m.id, d));
        let mut all: Vec<_> = old.chain(u.changed.iter().map(|m| m.id).zip(&fresh)).collect();
        all.sort_unstable_by_key(|x| x.0);
        if !sign::verify(dsa, &self.signed(me, u.version, u.expires, own.as_ref(), all.into_iter().map(|x| x.1)), &u.sig) {
            return Err(Reject::Forged);
        }
        let mut changes = vec![];
        for (m, d) in u.changed.iter().zip(&fresh) {
            if !self.find(&m.id).is_ok_and(|i| self.digests[i] == *d && self.members[i].online == m.online) {
                changes.push(Change::Set(m.id));
            }
        }
        for (m, kept) in self.members.iter().zip(&kept) {
            if !kept && u.changed.binary_search_by(|x| x.id.cmp(&m.id)).is_err() {
                changes.push(Change::Gone(m.id));
            }
        }
        let mut keep = kept.iter();
        self.members.retain(|_| *keep.next().unwrap());
        let mut keep = kept.iter();
        self.digests.retain(|_| *keep.next().unwrap());
        for (m, d) in u.changed.into_iter().zip(fresh) {
            self.put(m, d);
        }
        (self.version, self.expires, self.sig, self.own) = (u.version, u.expires, u.sig, own);
        Ok(changes)
    }
    fn put(&mut self, m: Member, d: [u8; 32]) {
        match self.find(&m.id) {
            Ok(i) => (self.members[i], self.digests[i]) = (m, d),
            Err(i) => {
                self.members.insert(i, m);
                self.digests.insert(i, d);
            }
        }
    }

    /// 重新加入之后收到的全量：不管现有的是哪个版本，都以它为准。
    pub(crate) fn replace(&mut self, now: u64, u: Update, dsa: &[u8], me: &NodeId) -> Result<Vec<Change>, Reject> {
        let old = std::mem::take(&mut self.version);
        let done = self.apply(now, u, dsa, me);
        if done.is_err() {
            self.version = old;
        }
        done
    }
    /// 以下几个供控制器改动成员表；改完要重新 [`seal`](Map::seal)。记录没有变化时 set 返回 false。
    pub(crate) fn set(&mut self, m: Member) -> bool {
        let d = m.digest();
        if self.find(&m.id).is_ok_and(|i| self.digests[i] == d) {
            return false;
        }
        self.put(m, d);
        true
    }
    pub(crate) fn remove(&mut self, id: &NodeId) -> Option<Member> {
        let i = self.find(id).ok()?;
        self.digests.remove(i);
        Some(self.members.remove(i))
    }
    pub(crate) fn seal(&mut self, version: u64, expires: u64, sign: impl FnOnce(&[u8]) -> Vec<u8>) {
        (self.version, self.expires) = (version, expires);
        self.sig = sign(&digest_all(&self.net, version, expires, self.digests.iter()));
    }
    pub(crate) fn set_online(&mut self, id: &NodeId, on: bool) {
        if let Ok(i) = self.find(id) {
            self.members[i].online = on;
        }
    }
    /// 从 base 到当前版本的更新，按长度拆开。changed 是有变化的记录。
    pub(crate) fn update<'a>(&self, base: u64, changed: impl Iterator<Item = &'a Member>, removed: Vec<NodeId>) -> Vec<Update> {
        let mut parts = vec![Update { version: self.version, base, expires: self.expires, removed, ..Default::default() }];
        let mut size = 0;
        for m in changed {
            size += m.weight();
            if size > PART {
                size = m.weight();
                parts.last_mut().unwrap().more = true;
                parts.push(Update { version: self.version, base, expires: self.expires, ..Default::default() });
            }
            parts.last_mut().unwrap().changed.push(m.clone());
        }
        parts.last_mut().unwrap().sig = self.sig.clone();
        parts
    }
    /// 同上，但只是其中一部分成员，几台设备共用；各自的视图和签名另见 [`Map::last`]。没有变化时为空。
    pub(crate) fn shared<'a>(&self, base: u64, changed: impl Iterator<Item = &'a Member>, removed: Vec<NodeId>) -> Vec<Update> {
        let mut parts = self.update(base, changed, removed);
        parts.retain(|p| !(p.changed.is_empty() && p.removed.is_empty()));
        for p in &mut parts {
            (p.more, p.sig) = (true, vec![]);
        }
        parts
    }
    /// 接在共用的部分后面，每台设备不同。视图没有变时 view 为空。
    pub(crate) fn last(&self, base: u64, view: Option<&str>, path: Vec<u8>, sig: &[u8]) -> Vec<Update> {
        let head = Update { version: self.version, base, expires: self.expires, ..Default::default() };
        let mut rest = view.unwrap_or_default();
        let mut parts = vec![];
        // 引号写进 JSON 字符串时要多占一个字节，所以每段只取一半
        while rest.len() > PART / 2 {
            let cut = (0..=PART / 2).rev().find(|i| rest.is_char_boundary(*i)).unwrap_or(0);
            let (now, later) = rest.split_at(cut);
            rest = later;
            parts.push(Update { more: true, sheet: Some(Part { view: Some(now.into()), path: vec![] }), ..head.clone() });
        }
        parts.push(Update { sheet: Some(Part { view: view.map(|_| rest.into()), path }), sig: sig.to_vec(), ..head });
        parts
    }

    /// 谁在线，见 [`Notice::Online`](crate::Notice::Online)。
    pub(crate) fn online(&self) -> Vec<u8> {
        online(self.members.iter())
    }
    /// 返回有变化的成员。
    pub(crate) fn apply_online(&mut self, bits: &[u8]) -> Vec<NodeId> {
        let mut changed = vec![];
        for (i, m) in self.members.iter_mut().enumerate() {
            let on = bits.get(i / 8).is_some_and(|b| b >> (i % 8) & 1 != 0);
            if on != m.online {
                m.online = on;
                changed.push(m.id);
            }
        }
        changed
    }

    /// 去掉不该有的内容之后的表；没有这种内容时返回空，用原来的表即可。
    ///
    /// 签名只说明是控制器给的。控制器不能借成员的地址把公网流量引进隧道，也不能借名称往终端上写控制序列：
    /// 不在地址池内的 IPv4 地址去掉，不在本网络网段内的 IPv6 地址换成由编号算出的，名称和标签只留合法的字符。
    pub(crate) fn vetted(&self, pool: Option<Prefix>) -> Option<Map> {
        let six = net6(&self.net);
        let ip4 = |a: &Ipv4Addr| pool.is_some_and(|p| p.contains((*a).into()));
        let plain = |s: &String| (1..=63).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-');
        let good = |m: &Member| m.ip4.iter().all(ip4) && six.contains(m.ip6.into()) && plain(&m.name) && m.tags.iter().all(plain);
        if self.members.iter().all(good) {
            return None;
        }
        let mut map = self.clone();
        for m in map.members.iter_mut().filter(|m| !good(m)) {
            m.ip4 = m.ip4.filter(ip4);
            if !six.contains(m.ip6.into()) {
                m.ip6 = derive_ip6(&self.net, &m.id, 0);
            }
            if !plain(&m.name) {
                m.name = tidy_name(&m.name);
            }
            m.tags.retain(plain);
        }
        Some(map)
    }

    /// 建立按目的地址查对端的表。对每个成员的每个网段调用一次 pick，返回空就不收：
    /// 自己的地址为 `/32` 和 `/128`；已批准的网段，未选用的不收；出口为 `0.0.0.0/0` 和 `::/0`，只收选中的那个。
    /// 同一网段有几个提供者时，按 id 排序；成员自己的地址总是优先，别人的网段抢不走。
    /// first 是本机自己指定的，同一网段以它为准，但同样不能抢走成员的地址。
    pub fn lpm<V>(&self, first: Vec<(Prefix, V)>, mut pick: impl FnMut(&Member, Prefix) -> Option<V>) -> Lpm<V> {
        let mut hosts: Vec<Prefix> = self.members.iter().flat_map(Member::addrs).map(Prefix::host).collect();
        hosts.sort();
        let mut all = first;
        all.retain(|x| hosts.binary_search(&x.0).is_err());
        for m in &self.members {
            let routes = m.routes.iter().copied().filter(|r| !r.is_default() && hosts.binary_search(r).is_err());
            let exits = [(m.exit.v4, IpAddr::V4(Ipv4Addr::UNSPECIFIED)), (m.exit.v6, IpAddr::V6(Ipv6Addr::UNSPECIFIED))];
            let exits = exits.into_iter().filter(|e| e.0).map(|e| Prefix::new(e.1, 0));
            for p in m.addrs().map(Prefix::host).chain(routes).chain(exits) {
                all.extend(pick(m, p).map(|v| (p, v)));
            }
        }
        Lpm::new(all)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wwg_crypto::Identity;

    const ME: NodeId = NodeId([1; 32]);

    fn member(n: u8) -> Member {
        let id = NodeId([n; 32]);
        Member {
            id,
            name: format!("n{n}"),
            kem: [n; 32],
            ip4: Some([100, 64, 0, n].into()),
            ip6: derive_ip6(&NetworkId([0; 16]), &id, 0),
            mac: derive_mac(&id, 0),
            cipher: Cipher::Aes,
            routes: vec![],
            exit: Exit::default(),
            relay: false,
            bridge: vec![],
            lend: vec![],
            loans: vec![],
            tags: vec![],
            online: false,
        }
    }
    /// 签名覆盖每个字段，而且字段之间、列表各项之间没有歧义。
    #[test]
    fn digest_covers_everything() {
        let base = || Member { routes: vec!["10.0.0.0/8".parse().unwrap()], tags: vec!["ab".into(), "c".into()], ..member(1) };
        let edits: [fn(&mut Member); 25] = [
            |m| m.id.0[31] ^= 1,
            |m| m.name.push('x'),
            |m| m.kem[0] ^= 1,
            |m| m.ip4 = None,
            |m| m.ip4 = Some([1, 2, 3, 4].into()),
            |m| m.ip6 = Ipv6Addr::LOCALHOST,
            |m| m.mac.0[5] ^= 1,
            |m| m.cipher = Cipher::ChaCha,
            |m| m.routes.clear(),
            |m| m.routes[0].len = 9,
            |m| m.routes.push(m.routes[0]),
            |m| m.exit.v4 = true,
            |m| m.exit.v6 = true,
            |m| m.relay = true,
            |m| m.bridge.push(([1, 2, 3, 4].into(), Mac([2; 6]))),
            |m| m.bridge.push(([1, 2, 3, 4].into(), Mac([3; 6]))),
            |m| m.tags = vec!["a".into(), "bc".into()],
            |m| m.tags = vec!["abc".into()],
            |m| m.tags.swap(0, 1),
            |m| m.tags.clear(),
            |m| m.lend.push(Prefix::v4([1, 2, 3, 4], 32)),
            |m| m.lend.push(Prefix::v4([1, 2, 3, 5], 32)),
            |m| m.loans.push(Loan { ip: [1, 2, 3, 4].into(), via: NodeId([2; 32]) }),
            |m| m.loans.push(Loan { ip: [1, 2, 3, 4].into(), via: NodeId([3; 32]) }),
            |m| m.loans.push(Loan { ip: [1, 2, 3, 5].into(), via: NodeId([2; 32]) }),
        ];
        let mut seen = std::collections::HashSet::from([base().digest()]);
        for (i, f) in edits.iter().enumerate() {
            let mut m = base();
            f(&mut m);
            assert!(seen.insert(m.digest()), "第 {i} 种改动没有反映在散列里");
        }
        assert_eq!(Member { online: true, ..base() }.digest(), base().digest());
        // 经 JSON 往返不变
        let far = Ipv6Addr::from([0xAB; 16]).into();
        let (lend, loans) = (vec![Prefix::host(far); 9], vec![Loan { ip: far, via: NodeId([0xCD; 32]) }; 9]);
        let m = Member { bridge: vec![(far, Mac([2; 6]))], exit: Exit { v4: true, v6: false }, lend, loans, ..base() };
        assert_eq!(serde_json::from_str::<Member>(&serde_json::to_string(&m).unwrap()).unwrap(), m);
        assert!(serde_json::to_string(&m).unwrap().len() < m.weight());
    }
    #[test]
    fn apply_is_all_or_nothing() {
        let ctl = Identity::generate();
        let dsa = ctl.dsa_public();
        let mut a = Map::new(NetworkId([0; 16]));
        for n in [5, 1, 3, 9] {
            assert!(a.set(member(n)) && !a.set(member(n)));
        }
        a.seal(10, 1000, |m| ctl.sign(m));
        let full = |m: &Map| m.update(0, m.members().iter(), vec![]).remove(0);
        let mut b = Map::new(NetworkId([0; 16]));
        // 次序不影响结果；重复的编号不行
        let mut u = full(&a);
        u.changed.reverse();
        assert_eq!(b.apply(0, Update { changed: [&u.changed[..], &u.changed[..1]].concat(), ..u.clone() }, dsa, &ME), Err(Reject::Forged));
        assert_eq!(b.apply(1000, u.clone(), dsa, &ME), Err(Reject::Expired));
        assert_eq!(b.apply(999, u.clone(), dsa, &ME).unwrap(), [1, 3, 5, 9].map(|n| Change::Set(NodeId([n; 32]))));
        assert_eq!(b.apply(0, u, dsa, &ME), Err(Reject::Stale));
        // 增量：同时增、删、改
        a.remove(&NodeId([3; 32]));
        a.set(member(4));
        a.set(Member { name: "x".into(), ..member(5) });
        a.seal(11, 1000, |m| ctl.sign(m));
        let changed = [4, 5].map(|n| a.get(&NodeId([n; 32])).unwrap());
        let u = a.update(10, changed.into_iter(), vec![NodeId([3; 32])]).remove(0);
        let old = b.members().to_vec();
        assert_eq!(b.apply(0, Update { base: 9, ..u.clone() }, dsa, &ME), Err(Reject::Gap));
        assert_eq!(b.apply(0, Update { removed: vec![], ..u.clone() }, dsa, &ME), Err(Reject::Forged));
        assert_eq!(b.apply(0, u.clone(), Identity::generate().dsa_public(), &ME), Err(Reject::Forged));
        assert_eq!((b.version(), b.members()), (10, &old[..]));
        let ids = [Change::Set(NodeId([4; 32])), Change::Set(NodeId([5; 32])), Change::Gone(NodeId([3; 32]))];
        assert_eq!(b.apply(0, u, dsa, &ME).unwrap(), ids);
        assert_eq!((b.version(), b.members()), (11, a.members()));
        // 全量只报告真正的差别
        a.remove(&NodeId([1; 32]));
        a.set_online(&NodeId([9; 32]), true);
        a.seal(12, 1000, |m| ctl.sign(m));
        assert_eq!(b.apply(0, full(&a), dsa, &ME).unwrap(), [Change::Set(NodeId([9; 32])), Change::Gone(NodeId([1; 32]))]);
        let mut c: Map = serde_json::from_str(&serde_json::to_string(&b).unwrap()).unwrap();
        assert!(c.verify(dsa, &ME) && c.members() == b.members());
        c.members.swap(0, 1);
        assert!(!c.verify(dsa, &ME));
    }
    #[test]
    fn online_bits() {
        let mut a = Map::new(NetworkId([0; 16]));
        assert!((1..=17).all(|n| a.set(member(n))));
        let mut b = a.clone();
        [1, 8, 9, 17].iter().for_each(|n| a.set_online(&NodeId([*n; 32]), true));
        assert_eq!(a.online(), [0x81, 1, 1]);
        assert_eq!(b.apply_online(&a.online()).len(), 4);
        assert_eq!(b.members(), a.members());
        assert_eq!(b.apply_online(&a.online()), vec![]);
        assert_eq!(b.apply_online(&[1]).len(), 3);
    }
    /// 别人批准到的 /32 网段不能抢走成员自己的地址。
    #[test]
    fn hosts_come_first() {
        let mut a = Map::new(NetworkId([0; 16]));
        let thief = ["100.64.0.2/32", "100.64.0.0/24", "0.0.0.0/0"].map(|p| p.parse().unwrap());
        a.set(Member { routes: thief.to_vec(), ..member(1) });
        a.set(member(2));
        // 本机指定的排在最前，但抢不走成员的地址。
        let mine: Vec<(Prefix, u8)> = ["100.64.0.1/32", "10.1.0.0/16", "8.8.8.0/24"].map(|p| (p.parse().unwrap(), 99)).to_vec();
        let t = a.lpm(mine, |m, _| (m.id.0[0] == 1).then_some(1));
        assert_eq!(["100.64.0.1", "8.8.8.8"].map(|x| t.lookup(x.parse().unwrap()).to_vec()), [vec![1], vec![99]]);
        let t = a.lpm(vec![], |m, _| Some(m.id.0[0]));
        let at = |n| t.lookup([100, 64, 0, n].into());
        assert_eq!((at(1), at(2), at(3)), (&[1][..], &[2][..], &[1][..]));
        assert!(t.lookup([8, 8, 8, 8].into()).is_empty());
    }
    #[test]
    fn pools() {
        for good in ["10.0.0.0/8", "10.1.2.0/30", "172.31.0.0/16", "192.168.0.0/16", "100.64.0.0/10"] {
            assert!(private_pool(&good.parse().unwrap()), "{good}");
        }
        for bad in
            ["0.0.0.0/0", "0.0.0.0/1", "1.0.0.0/8", "8.0.0.0/5", "10.0.0.0/7", "10.0.0.0/31", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "fd00::/64"]
        {
            assert!(!private_pool(&bad.parse().unwrap()), "{bad}");
        }
    }
    #[test]
    fn mac_text() {
        assert_eq!("02-00-5e-10-00-FF".parse(), Ok(Mac([2, 0, 0x5E, 0x10, 0, 0xFF])));
        assert_eq!(Mac([2, 0, 0x5E, 0x10, 0, 0xFF]).to_string(), "02:00:5e:10:00:ff");
        for bad in ["", "1:2:3:4:5", "1:2:3:4:5:6:7", "1:2:3:4:5:100", "1:2:3:4:5:g"] {
            assert!(bad.parse::<Mac>().is_err());
        }
    }
}
