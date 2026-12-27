//! 二层语义（TAP 模式）：以太头的省略、压缩与重建，本机代答 ARP 和邻居发现，广播和组播的处理。
//!
//! 压缩上下文的建立（控制帧 `0x58`，S = 1）：
//!
//! ```text
//! 发送端 → 接收端   0x58 | 1 | 上下文号 u8 | 以太头长 u8（14，带 VLAN 标签时 18）| 以太头
//! 接收端 → 发送端   0x58 | 2 | 其余原样送回
//! ```
//!
//! 确认之前一直发完整以太帧，每秒最多重发一次建立请求，由后续的帧带动，不需要定时器。
//! 确认里带有完整的以太头，与现在的内容一致才算数，因此迟到的旧确认没有害处。
//! 上下文号闲置满 30 秒才改作他用，那时用旧含义发出的帧早已送达或丢弃。
use crate::ip::{self, ICMP6, UDP};
use crate::wire::{COMPRESSED, Control, ETHERNET, ROOM};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use wwg_base::Buf;

pub type Mac = [u8; 6];
const BROADCAST: Mac = [0xFF; 6];

/// 完整以太帧比省略以太头多出的字节数，不含 VLAN 标签。
pub const FULL: usize = 15;

const ARP: u16 = 0x0806;
const IP4: u16 = 0x0800;
const IP6: u16 = 0x86DD;
const VLAN: [u16; 2] = [0x8100, 0x88A8];

/// 建立请求的最短重发间隔。
const AGAIN: f64 = 1.0;
/// 上下文号闲置这么久才能改作他用。
const QUIET: f64 = 30.0;

/// 由 NodeID 派生的虚拟 MAC：置本地管理位，清组播位。
pub fn virtual_mac(node: &[u8; 32]) -> Mac {
    [node[0] & 0xFC | 2, node[1], node[2], node[3], node[4], node[5]]
}

fn mac(b: &[u8], at: usize) -> Mac {
    b[at..at + 6].try_into().unwrap()
}
fn be16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(*b.get(at..)?.first_chunk()?))
}
/// 跳过最多两层 VLAN 标签，返回以太类型和内容的位置。至少有 14 字节时才返回。
fn open(frame: &[u8]) -> Option<(u16, usize)> {
    let mut at = 12;
    while at < 20 && VLAN.contains(&be16(frame, at)?) {
        at += 4;
    }
    Some((be16(frame, at)?, at + 2))
}

/// 以太头连同 VLAN 标签的长度，后面就是 IP 包。
pub fn head_len(frame: &[u8]) -> usize {
    open(frame).map_or(14, |x| x.1).min(frame.len())
}

/// 给 IP 包加上以太头。放不下时返回 None。
pub fn wrap(dst: Mac, src: Mac, pkt: &[u8]) -> Option<Buf> {
    let kind = if pkt.first()? >> 4 == 4 { IP4 } else { IP6 };
    join(&[&dst, &src, &kind.to_be_bytes(), pkt])
}
/// 取出以太帧里的 IP 包，跳过最多两层 VLAN 标签。`incoming` 放行的 IP 帧，这里一定取得出来，
/// 上层据此核对源地址。带标签的也要核对：内核把 VLAN 0 的帧当作没有标签的收下。
pub fn ip_of(frame: &[u8]) -> Option<&[u8]> {
    let (kind, at) = open(frame)?;
    let pkt = ip::trim(&frame[at..])?;
    matches!((kind, pkt[0] >> 4), (IP4, 4) | (IP6, 6)).then_some(pkt)
}
fn join(parts: &[&[u8]]) -> Option<Buf> {
    if parts.iter().map(|p| p.len()).sum::<usize>() > ROOM {
        return None;
    }
    let mut b = Buf::new();
    parts.iter().for_each(|p| b.extend_from_slice(p));
    Some(b)
}

/// 可以压缩的以太头：14 字节，或带一层 VLAN 标签的 18 字节。其余为零。
#[derive(Clone, Copy, PartialEq, Eq)]
struct Head {
    len: u8,
    b: [u8; 18],
}
impl Head {
    fn new(h: &[u8]) -> Head {
        let mut b = [0; 18];
        b[..h.len()].copy_from_slice(h);
        Head { len: h.len() as u8, b }
    }
    /// 旧式的 802.3 帧在类型的位置放长度，逐帧不同，不值得压缩。
    fn of(frame: &[u8]) -> Option<Head> {
        let kind = be16(frame, 12)?;
        let n = if VLAN.contains(&kind) { 18 } else { 14 };
        (kind >= 0x600).then_some(Head::new(frame.get(..n)?))
    }
    fn bytes(&self) -> &[u8] {
        &self.b[..self.len as usize]
    }
}
struct Slot {
    head: Head,
    ready: bool,
    used: f64,
    asked: f64,
}

/// 与一个对端之间的以太头处理。与 `Link` 同生同灭：对端重启后，它那边的上下文已经没有了。
/// 不用压缩帧时不占堆内存。
pub struct Ether {
    local: Mac,
    peer: Mac,
    tx: Vec<Slot>,
    last: usize,
    rx: Vec<Option<Head>>,
    notice: Option<Buf>,
}

impl Ether {
    /// 本机的虚拟 MAC。
    pub fn me(&self) -> Mac {
        self.local
    }
    pub fn new(local: Mac, peer: Mac) -> Ether {
        Ether { local, peer, tx: vec![], last: 0, rx: vec![], notice: None }
    }

    /// 把源符号里的以太帧就地改成内层帧。返回 false 表示不是以太帧或放不下，应丢弃。
    /// 之后要取一次 `notice`。
    pub fn pack(&mut self, now: f64, sym: &mut Buf) -> bool {
        let len = sym.len();
        if !(2 + 14..ROOM).contains(&len) {
            return false;
        }
        let end = if let Some(n) = self.plain(&sym[2..]) {
            sym.copy_within(16..16 + n, 2);
            2 + n
        } else if let Some(h) = Head::of(&sym[2..])
            && let Some(id) = self.context(now, h)
        {
            sym.copy_within(2 + h.len as usize.., 4);
            sym[2..4].copy_from_slice(&[COMPRESSED, id]);
            4 + len - 2 - h.len as usize
        } else {
            sym.resize(len + 1);
            sym.copy_within(2..len, 3);
            sym[2] = ETHERNET;
            len + 1
        };
        sym.resize(end);
        sym[..2].copy_from_slice(&(end as u16 - 2).to_be_bytes());
        true
    }

    /// 这一帧除 IP 包以外最多还要多占几个字节：能省略以太头时为 0。
    pub fn extra(&self, frame: &[u8]) -> usize {
        if self.plain(frame).is_some() {
            return 0;
        }
        FULL + head_len(frame) - 14
    }

    /// 可以省略以太头时，返回 IP 包长。包后面的以太填充不属于内容，一并去掉。
    fn plain(&self, frame: &[u8]) -> Option<usize> {
        if frame[..6] != self.peer || frame[6..12] != self.local || VLAN.contains(&be16(frame, 12)?) {
            return None;
        }
        ip_of(frame).map(|p| p.len())
    }

    /// 对端已确认的上下文号。没有时登记，并准备好建立请求。
    fn context(&mut self, now: f64, head: Head) -> Option<u8> {
        if self.tx.get(self.last).is_none_or(|s| s.head != head) {
            self.last = match self.tx.iter().position(|s| s.head == head) {
                Some(k) => k,
                None => {
                    let new = Slot { head, ready: false, used: now, asked: f64::NEG_INFINITY };
                    if self.tx.len() < 256 {
                        self.tx.push(new);
                        self.tx.len() - 1
                    } else {
                        let k = (0..256).min_by(|&a, &b| self.tx[a].used.total_cmp(&self.tx[b].used))?;
                        if now - self.tx[k].used < QUIET {
                            return None;
                        }
                        self.tx[k] = new;
                        k
                    }
                }
            };
        }
        let (id, s) = (self.last as u8, &mut self.tx[self.last]);
        s.used = now;
        if !s.ready && now - s.asked >= AGAIN {
            s.asked = now;
            self.notice = Control::Context { confirm: false, id, head: head.bytes() }.encode();
        }
        s.ready.then_some(id)
    }

    /// 收到 `Control::Context`。之后要取一次 `notice`。
    pub fn on_context(&mut self, confirm: bool, id: u8, head: &[u8]) {
        if !matches!(head.len(), 14 | 18) {
            return;
        }
        let (k, h) = (id as usize, Head::new(head));
        if confirm {
            if let Some(s) = self.tx.get_mut(k).filter(|s| s.head == h) {
                s.ready = true;
            }
            return;
        }
        if self.rx.len() <= k {
            self.rx.resize(k + 1, None);
        }
        self.rx[k] = Some(h);
        self.notice = Control::Context { confirm: true, id, head }.encode();
    }

    /// 要发给对端的控制帧。丢了也没有关系：之后的帧会再次带动。
    pub fn notice(&mut self) -> Option<Buf> {
        self.notice.take()
    }

    /// 把收到的内层帧还原成以太帧。不是承载以太帧的类型、上下文未知或长度不对时返回 None。
    pub fn unpack(&self, frame: &[u8]) -> Option<Buf> {
        match *frame.first()? {
            0x40..0x50 | 0x60..0x70 => wrap(self.local, self.peer, ip::trim(frame)?),
            ETHERNET if frame.len() > 14 => join(&[&frame[1..]]),
            COMPRESSED => {
                let h = self.rx.get(*frame.get(1)? as usize)?.as_ref()?;
                join(&[h.bytes(), &frame[2..]])
            }
            _ => None,
        }
    }
}

/// 本机发出的以太帧该怎么办。
#[derive(Debug)]
pub enum Verdict {
    /// 本机代答：把这个以太帧写回网卡。
    Reply(Buf),
    /// 单播，发给拥有这个 MAC 的对端。
    To(Mac),
    /// 已开启的组播或广播：逐个单播复制给订阅者。
    Copy,
    Drop,
}

enum Class {
    /// ARP 请求或邻居请求：询问的地址。
    Ask(IpAddr),
    Unicast,
    Group(IpAddr),
    /// 只在本地链路有意义，不跨隧道传播：ARP 应答、邻居通告、路由通告、重定向、DHCP，以及非 IP 的组播。
    Local,
}

fn classify(frame: &[u8]) -> Option<Class> {
    let (kind, at) = open(frame)?;
    if VLAN.contains(&kind) {
        return None; // 标签多于两层：内核会把 VLAN 0 的逐层剥掉，里面可能藏着 ARP
    }
    if kind < 0x600 {
        return None; // 这里是长度而不是类型：LLC/SNAP 封装，里面同样可能藏着 ARP
    }
    let body = &frame[at..];
    let group = frame[0] & 1 == 1;
    if kind == ARP {
        // 以太网上的 IPv4，操作 1 为请求
        let ask = body.len() >= 28 && body[..8] == [0, 1, 8, 0, 6, 4, 0, 1];
        return Some(if ask { Class::Ask(Ipv4Addr::from(*body[24..].first_chunk::<4>()?).into()) } else { Class::Local });
    }
    if kind != IP4 && kind != IP6 {
        return Some(if group { Class::Local } else { Class::Unicast });
    }
    let i = ip::parse(body)?;
    if (kind == IP4) != i.src.is_ipv4() {
        return None;
    }
    if i.proto == ICMP6 && !i.tail && !i.src.is_ipv4() {
        let msg = &body[i.l4..i.len];
        match msg.first()? {
            135 => return Some(Class::Ask(Ipv6Addr::from(*msg.get(8..)?.first_chunk::<16>()?).into())),
            133..=137 => return Some(Class::Local),
            _ => {}
        }
    }
    // 扩展头多到解析不完：可能是想藏住路由通告，正常的包不会这样。
    if !i.src.is_ipv4() && !i.tail && matches!(i.proto, 0 | 43 | 44 | 51 | 60) {
        return None;
    }
    let dhcp = if i.src.is_ipv4() { 67..=68 } else { 546..=547 };
    // 第一个分片里也有端口。
    if i.proto == UDP && !i.tail && be16(body, i.l4 + 2).is_some_and(|p| dhcp.contains(&p)) {
        return Some(Class::Local);
    }
    Some(if ip::is_group(i.dst) {
        Class::Group(i.dst)
    } else if mac(frame, 0) == BROADCAST {
        Class::Group(Ipv4Addr::BROADCAST.into())
    } else if group {
        Class::Group(i.dst)
    } else {
        Class::Unicast
    })
}

/// 判断本机网卡交来的以太帧（可以是还没切开的大包）。
///
/// - `lookup`：隧道里哪个 MAC 负责这个 IP。没有时返回 None，请求被丢弃。
///   桥接时，本地物理侧的地址也要返回 None，由设备自己应答。
/// - `joined`：是否开启了这个组播地址；`255.255.255.255` 代表全部广播。
pub fn outgoing(frame: &[u8], lookup: impl FnOnce(IpAddr) -> Option<Mac>, joined: impl FnOnce(IpAddr) -> bool) -> Verdict {
    match classify(frame) {
        // 查到的就是询问者自己时不答：那是它在检查地址冲突，回答会使它放弃自己的地址。
        Some(Class::Ask(ip)) => match lookup(ip).filter(|m| *m != mac(frame, 6)).and_then(|m| answer(frame, ip, m)) {
            Some(b) => Verdict::Reply(b),
            None => Verdict::Drop,
        },
        Some(Class::Unicast) => Verdict::To(mac(frame, 0)),
        Some(Class::Group(g)) if joined(g) => Verdict::Copy,
        _ => Verdict::Drop,
    }
}

/// 从隧道还原出的以太帧能否交给本机。`owns`：这个源 MAC 是否属于发来它的对端（虚拟 MAC 或经批准的桥接地址），
/// 不核对的话，对端可以让本机的网桥把别人的流量转给它。IP 源地址由上层另行核对。
pub fn incoming(frame: &[u8], owns: impl FnOnce(Mac) -> bool, joined: impl FnOnce(IpAddr) -> bool) -> bool {
    let ok = match classify(frame) {
        Some(Class::Unicast) => true,
        Some(Class::Group(g)) => joined(g),
        _ => false,
    };
    ok && frame[6] & 1 == 0 && owns(mac(frame, 6))
}

/// 替 owner 回答 ARP 请求或邻居请求。VLAN 标签原样保留。
fn answer(frame: &[u8], target: IpAddr, owner: Mac) -> Option<Buf> {
    let (_, at) = open(frame)?;
    let (body, asker) = (&frame[at..], &frame[6..12]);
    match target {
        IpAddr::V4(t) => {
            let head = [0, 1, 8, 0, 6, 4, 0, 2];
            join(&[asker, &owner, &frame[12..at], &head, &owner, &t.octets(), &body[8..18]])
        }
        IpAddr::V6(t) => {
            let IpAddr::V6(src) = ip::parse(body)?.src else { return None };
            // 检查地址冲突时源地址为空，应答发给全部节点，且不带“应请求”标志。
            let probe = src.is_unspecified();
            let (to, dst, flags) = if probe { (&[0x33, 0x33, 0, 0, 0, 1][..], Ipv6Addr::new(0xFF02, 0, 0, 0, 0, 0, 0, 1), 0x20) } else { (asker, src, 0x60) };
            let mut pkt = Buf::new();
            ip::head6(&mut pkt, ICMP6, 255, t, dst, 32);
            pkt.extend_from_slice(&[136, 0, 0, 0, flags, 0, 0, 0]);
            pkt.extend_from_slice(&t.octets());
            pkt.extend_from_slice(&[2, 1]); // 目标的链路层地址，长 8 字节
            pkt.extend_from_slice(&owner);
            ip::seal6(&mut pkt);
            join(&[to, &owner, &frame[12..at], &pkt])
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ip::tests::{make, segment};
    use wwg_base::Rng;

    const A: Mac = [2, 0, 0, 0, 0, 1];
    const B: Mac = [2, 0, 0, 0, 0, 2];
    const X: Mac = [0x52, 0x54, 0, 1, 2, 3];

    fn eth(dst: Mac, src: Mac, tag: &[u8], kind: u16, body: &[u8]) -> Vec<u8> {
        [&dst[..], &src, tag, &kind.to_be_bytes(), body].concat()
    }
    fn send(e: &mut Ether, now: f64, frame: &[u8]) -> Buf {
        let mut s = Buf::symbol(frame);
        assert!(e.pack(now, &mut s));
        assert_eq!(s.len(), 2 + u16::from_be_bytes([s[0], s[1]]) as usize);
        s
    }
    /// 把 a 的通知交给 b，再把 b 的确认交回来。
    fn exchange(a: &mut Ether, b: &mut Ether) -> bool {
        let Some(n) = a.notice() else { return false };
        let Some(Control::Context { confirm, id, head }) = Control::decode(&n) else { panic!() };
        b.on_context(confirm, id, head);
        let n = b.notice().unwrap();
        let Some(Control::Context { confirm: true, id, head }) = Control::decode(&n) else { panic!() };
        a.on_context(true, id, head);
        true
    }
    fn no(_: IpAddr) -> bool {
        false
    }

    #[test]
    fn mac_bits() {
        assert_eq!(virtual_mac(&[0xFF; 32]), [0xFE, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
        assert_eq!(virtual_mac(&[0; 32])[0], 2);
    }

    #[test]
    fn plain_frames_lose_only_the_header() {
        let (mut a, b) = (Ether::new(A, B), Ether::new(B, A));
        for pkt in [make("10.0.0.1", "10.0.0.2", 6, &segment(16, &[], b"hello")), make("fd00::1", "fd00::2", 17, &[0; 900])] {
            let kind = if pkt[0] >> 4 == 4 { IP4 } else { IP6 };
            let f = eth(B, A, &[], kind, &pkt);
            let s = send(&mut a, 1.0, &f);
            assert_eq!(s[2..], pkt);
            assert_eq!(b.unpack(&s[2..]).unwrap()[..], f);
            // 外层填充由 IP 长度截去
            assert_eq!(b.unpack(&[&s[2..], &[0; 33]].concat()).unwrap()[..], f);
            // 以太填充不传
            assert_eq!(send(&mut a, 1.0, &[&f[..], &[0; 6]].concat())[2..], pkt);
            assert_eq!(ip_of(&f), Some(&pkt[..]));
        }
        assert!(a.notice().is_none() && a.tx.is_empty());
    }

    /// 三个条件中任何一个不满足，都必须带以太头。
    #[test]
    fn other_frames_keep_the_header() {
        let v4 = make("10.0.0.1", "10.0.0.2", 17, &[0; 20]);
        let v6 = make("fd00::1", "fd00::2", 17, &[0; 20]);
        let mut long = v4.clone();
        long[3] += 1;
        let list = [
            eth(B, X, &[], IP4, &v4),
            eth(X, A, &[], IP4, &v4),
            eth(B, A, &[0x81, 0, 0, 5], IP4, &v4),
            eth(B, A, &[], IP6, &v4),
            eth(B, A, &[], IP4, &v6),
            eth(B, A, &[], 0x88B5, b"anything"),
            eth(B, A, &[], IP4, &long),
            eth(B, A, &[], IP4, b""),
            eth(B, A, &[], 5, b"hello"),
            eth(BROADCAST, A, &[0x88, 0xA8, 0, 1, 0x81, 0, 0, 2], IP4, &v4),
        ];
        for (k, f) in list.iter().enumerate() {
            let (mut a, mut b) = (Ether::new(A, B), Ether::new(B, A));
            let s = send(&mut a, 1.0, f);
            assert_eq!((s[2], &s[3..]), (0x10, &f[..]));
            assert_eq!(b.unpack(&s[2..]).unwrap()[..], *f);
            let small = k == 8; // 802.3 帧不建上下文
            assert_eq!(exchange(&mut a, &mut b), !small);
            let s = send(&mut a, 1.1, f);
            assert_eq!(b.unpack(&s[2..]).unwrap()[..], *f);
            if !small {
                let h = if f[12] == 0x81 || f[12] == 0x88 && f[13] == 0xA8 { 18 } else { 14 };
                assert_eq!((s[2], s.len()), (0x20, 2 + 2 + f.len() - h), "{k}");
            }
        }
        let (mut a, b) = (Ether::new(A, B), Ether::new(B, A));
        let mut s = Buf::symbol(&[0; 13]);
        assert!(!a.pack(1.0, &mut s));
        let mut s = Buf::symbol(&[0; ROOM - 2]);
        assert!(!a.pack(1.0, &mut s));
        let mut s = Buf::symbol(&[0; ROOM - 3]);
        assert!(a.pack(1.0, &mut s) && b.unpack(&s[2..]).is_some());
    }

    #[test]
    fn unconfirmed_context_is_not_used() {
        let (mut a, mut b) = (Ether::new(A, B), Ether::new(B, A));
        let f = eth(B, X, &[], 0x88B5, b"data");
        assert_eq!(send(&mut a, 1.0, &f)[2], 0x10);
        assert!(a.notice().is_some()); // 丢失
        assert_eq!(send(&mut a, 1.5, &f)[2], 0x10);
        assert!(a.notice().is_none()); // 不到一秒，不重发
        assert_eq!(send(&mut a, 2.1, &f)[2], 0x10);
        // 确认的内容不符，不算
        let mut other = f[..14].to_vec();
        other[0] ^= 4;
        a.on_context(true, 0, &other);
        a.on_context(true, 7, &f[..14]);
        a.on_context(true, 0, b"short");
        assert_eq!(send(&mut a, 2.2, &f)[2], 0x10);
        assert!(exchange(&mut a, &mut b));
        assert_eq!(send(&mut a, 2.3, &f)[2..], [&[0x20, 0][..], b"data"].concat());
        assert!(b.unpack(&[0x20, 1, 0]).is_none() && b.unpack(&[0x20]).is_none() && b.unpack(&[]).is_none());
    }

    /// 上下文号用完后：正在使用的不会被挤掉，闲置 30 秒的才改作他用。
    #[test]
    fn context_numbers_are_reused_safely() {
        let (mut a, mut b) = (Ether::new(A, B), Ether::new(B, A));
        let frame = |k: u16| eth(B, [2, 9, 9, 9, (k >> 8) as u8, k as u8], &[], 0x88B5, &k.to_be_bytes());
        for k in 0..256 {
            send(&mut a, 1.0, &frame(k));
            assert!(exchange(&mut a, &mut b));
        }
        let s = send(&mut a, 2.0, &frame(300));
        assert!(s[2] == 0x10 && a.notice().is_none() && a.tx.len() == 256);
        for k in 1..256 {
            assert_eq!(send(&mut a, 20.0, &frame(k))[2], 0x20);
        }
        assert_eq!(send(&mut a, 32.0, &frame(300))[2], 0x10); // 占用 0 号
        assert!(exchange(&mut a, &mut b));
        for k in [300, 1, 255] {
            let s = send(&mut a, 33.0, &frame(k));
            assert_eq!(s[2], 0x20);
            assert_eq!(b.unpack(&s[2..]).unwrap()[..], frame(k));
        }
        assert_eq!(send(&mut a, 33.0, &frame(0))[2], 0x10);
    }

    fn arp(op: u8, src: Mac, spa: [u8; 4], tpa: [u8; 4]) -> Vec<u8> {
        [&[0, 1, 8, 0, 6, 4, 0, op][..], &src, &spa, &[0; 6], &tpa].concat()
    }

    #[test]
    fn arp_is_answered_locally() {
        let table = |ip: IpAddr| match ip.to_string().as_str() {
            "10.0.0.2" => Some(B),
            "10.0.0.1" => Some(A),
            _ => None,
        };
        for tag in [&[][..], &[0x81, 0, 0, 7]] {
            // 单播的请求（内核确认邻居是否还在）同样代答
            for dst in [BROADCAST, B] {
                let f = eth(dst, A, tag, ARP, &arp(1, A, [10, 0, 0, 1], [10, 0, 0, 2]));
                let Verdict::Reply(r) = outgoing(&f, table, no) else { panic!() };
                let mut want = arp(2, B, [10, 0, 0, 2], [10, 0, 0, 1]);
                want[18..24].copy_from_slice(&A);
                assert_eq!(r[..], eth(A, B, tag, ARP, &want));
            }
            for (spa, tpa) in [([10, 0, 0, 1], [10, 0, 0, 9]), ([0; 4], [10, 0, 0, 1]), ([10, 0, 0, 1], [10, 0, 0, 1])] {
                let f = eth(BROADCAST, A, tag, ARP, &arp(1, A, spa, tpa));
                assert!(matches!(outgoing(&f, table, |_| true), Verdict::Drop));
            }
            let f = eth(B, A, tag, ARP, &arp(2, A, [10, 0, 0, 1], [10, 0, 0, 2]));
            assert!(matches!(outgoing(&f, table, |_| true), Verdict::Drop));
            assert!(!incoming(&f, |_| true, |_| true));
        }
    }

    #[test]
    fn neighbor_solicitation_is_answered_locally() {
        let target: Ipv6Addr = "fd00::2".parse().unwrap();
        let table = |ip: IpAddr| if ip == IpAddr::V6(target) { Some(B) } else { Some(A) };
        let ns = |src: &str, t: Ipv6Addr| {
            let body = [&[135, 0, 0, 0, 0, 0, 0, 0][..], &t.octets(), &[1, 1], &A].concat();
            eth([0x33, 0x33, 0xFF, 0, 0, 2], A, &[], IP6, &make(src, "ff02::1:ff00:2", ICMP6, &body))
        };
        for (src, dst, to, flags) in [("fd00::1", "fd00::1", A, 0x60), ("::", "ff02::1", [0x33, 0x33, 0, 0, 0, 1], 0x20)] {
            let Verdict::Reply(r) = outgoing(&ns(src, target), table, no) else { panic!() };
            assert_eq!((mac(&r, 0), mac(&r, 6), be16(&r, 12)), (to, B, Some(IP6)));
            let body = [&[136, 0, 0, 0, flags, 0, 0, 0][..], &target.octets(), &[2, 1], &B].concat();
            let mut want = make("fd00::2", dst, ICMP6, &body);
            want[7] = 255;
            assert_eq!(r[14..], want);
        }
        // 检查自己的地址是否冲突
        assert!(matches!(outgoing(&ns("::", "fd00::1".parse().unwrap()), table, no), Verdict::Drop));
        assert!(matches!(outgoing(&ns("fd00::1", target), |_| None, no), Verdict::Drop));
        assert!(!incoming(&ns("fd00::1", target), |_| true, |_| true));
    }

    #[test]
    fn local_only_and_groups() {
        let udp = |sport: u16, dport: u16| [&sport.to_be_bytes()[..], &dport.to_be_bytes(), &[0, 12, 0, 0, 1, 2, 3, 4]].concat();
        let all = |f: &[u8], join: bool| (outgoing(f, |_| Some(B), |_| join), incoming(f, |m| m == A, |_| join));
        // 永远不过隧道的
        let mut hidden = vec![];
        for k in 0..12 {
            hidden.extend([if k < 11 { 60 } else { ICMP6 }, 0, 1, 4, 0, 0, 0, 0]);
        }
        hidden.extend([134, 0, 0, 0]);
        let mut offer = make("10.0.0.1", "10.0.0.2", UDP, &udp(67, 68));
        offer[6] = 0x20; // 大的 DHCP 应答的第一片
        for f in [
            eth(BROADCAST, A, &[], IP4, &make("0.0.0.0", "255.255.255.255", UDP, &udp(68, 67))),
            eth(B, A, &[], IP4, &make("10.0.0.1", "10.0.0.2", UDP, &udp(67, 68))),
            eth([0x33, 0x33, 0, 1, 0, 2], A, &[], IP6, &make("fe80::1", "ff02::1:2", UDP, &udp(546, 547))),
            eth([0x33, 0x33, 0, 0, 0, 1], A, &[], IP6, &make("fe80::1", "ff02::1", ICMP6, &[134, 0, 0, 0, 0, 0, 0, 0])),
            eth(B, A, &[], IP6, &make("fe80::1", "fd00::2", ICMP6, &[136; 32])),
            eth(B, A, &[], IP6, &make("fe80::1", "fd00::2", 60, &[&[ICMP6, 0, 1, 4, 0, 0, 0, 0][..], &[134; 8]].concat())),
            eth(B, A, &[], IP6, &make("fe80::1", "fd00::2", 60, &hidden)),
            eth([1, 0x80, 0xC2, 0, 0, 0], A, &[], 0x27, &[0; 39]), // 生成树
            eth(B, A, &[], IP4, &[0x45, 0, 0]),
            eth(B, A, &[], IP4, &offer),
        ] {
            assert!(matches!(all(&f, true), (Verdict::Drop, false)), "{f:x?}");
        }
        // 组播和广播，开启后才复制
        for (f, key) in [
            (eth([1, 0, 0x5E, 0, 0, 251], A, &[], IP4, &make("10.0.0.1", "224.0.0.251", UDP, &udp(5353, 5353))), "224.0.0.251"),
            (eth([0x33, 0x33, 0, 0, 0, 251], A, &[], IP6, &make("fe80::1", "ff02::fb", UDP, &udp(5353, 5353))), "ff02::fb"),
            (eth(BROADCAST, A, &[], IP4, &make("10.0.0.1", "10.0.0.255", UDP, &udp(137, 137))), "255.255.255.255"),
            (eth(B, A, &[], IP4, &make("10.0.0.1", "224.0.0.251", UDP, &udp(5353, 5353))), "224.0.0.251"),
        ] {
            assert!(matches!(all(&f, false), (Verdict::Drop, false)));
            let want = |ip: IpAddr| ip.to_string() == key;
            assert!(matches!(outgoing(&f, |_| None, want), Verdict::Copy) && incoming(&f, |m| m == A, want));
        }
        // 单播；源 MAC 不属于对端的不收
        let f = eth(B, A, &[], IP4, &make("10.0.0.1", "10.0.0.2", UDP, &udp(9, 53)));
        assert!(matches!(all(&f, false), (Verdict::To(B), true)));
        assert!(!incoming(&f, |m| m == X, no));
        assert!(matches!(all(&eth(B, A, &[], 0x88B5, b""), false), (Verdict::To(B), true)));
    }

    /// 内核把 VLAN 0 的帧当作没有标签，并逐层剥掉：不能借标签绕过源地址核对或藏住 ARP。
    #[test]
    fn tags_hide_nothing() {
        let pkt = make("10.0.0.1", "10.0.0.2", UDP, &[0; 12]);
        let zero = [0x81, 0, 0, 0];
        for n in 0..3 {
            let f = eth(B, A, &zero.repeat(n), IP4, &pkt);
            assert!(incoming(&f, |_| true, no) && ip_of(&f) == Some(&pkt[..]));
            assert_eq!(send(&mut Ether::new(A, B), 1.0, &f)[2], if n == 0 { 0x45 } else { 0x10 });
        }
        for n in 1..6 {
            let f = eth(B, A, &zero.repeat(n), ARP, &arp(1, A, [10, 0, 0, 9], [10, 0, 0, 2]));
            assert!(!incoming(&f, |_| true, |_| true), "{n} 层标签");
        }
        assert!(!incoming(&eth(B, A, &zero.repeat(3), IP4, &pkt), |_| true, no));
    }

    #[test]
    fn random_bytes() {
        let mut rng = Rng(9);
        let (mut a, mut b) = (Ether::new(A, B), Ether::new(B, A));
        let ns = [&[135, 0, 0, 0, 0, 0, 0, 0][..], &[7; 16]].concat();
        let seeds = [
            eth(BROADCAST, A, &[], ARP, &arp(1, A, [1; 4], [2; 4])),
            eth(BROADCAST, A, &[], IP6, &make("fd00::1", "ff02::1:ff00:2", ICMP6, &ns)),
            eth(B, A, &[], IP4, &make("10.0.0.1", "10.0.0.2", UDP, &[0; 12])),
            eth(B, X, &[0x81, 0, 0, 1], IP6, &make("fd00::1", "fd00::2", 44, &[17, 0, 0, 0, 0, 0, 0, 1, 0, 67, 0, 68])),
        ];
        let (mut same, mut now) = (0, 0.0);
        for k in 0..300_000 {
            let mut f = seeds[k % 4].clone();
            for _ in 0..rng.below(4) {
                let at = rng.below(f.len() as u64) as usize;
                f[at] = rng.next() as u8;
            }
            f.truncate(rng.below(f.len() as u64 * 3) as usize);
            outgoing(&f, |_| Some(B), |_| true);
            // 放行的 IP 帧一定能取出 IP 包，否则上层就漏掉了源地址核对
            if incoming(&f, |_| true, |_| true) {
                let (kind, _) = open(&f).unwrap();
                assert!(ip_of(&f).is_some() || ![ARP, IP4, IP6, VLAN[0], VLAN[1]].contains(&kind));
            }
            // 收包端直接吃随机内容
            b.unpack(&f);
            if let Some(x) = f.first_mut() {
                let old = std::mem::replace(x, [0x10, 0x20, 0x45, 0x60][rng.below(4) as usize]);
                b.unpack(&f);
                f[0] = old;
            }
            // 发送端：控制帧随机丢失，还原后除以太填充外逐字节一致
            now += 0.01;
            let mut s = Buf::symbol(&f);
            if a.pack(now, &mut s) {
                if rng.below(2) == 0 {
                    exchange(&mut a, &mut b);
                }
                let back = b.unpack(&s[2..]).unwrap();
                assert!(f.starts_with(&back) && (back.len() == f.len() || s[2] >= 0x40));
                same += 1;
            }
        }
        assert!(same > 100_000 && a.tx.len() == 256);
    }
}
