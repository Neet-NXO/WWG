//! 系统的路由表：读出来，以及加、删路由的消息。格式见 net/route.h：rt_msghdr 之后依次是目的、网关、掩码……
use super::plan::Via;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use wwg_base::Prefix;

/// rt_msghdr 的长度。
const HEAD: usize = 92;
const VERSION: u8 = 5;
pub const ADD: u8 = 1;
pub const DELETE: u8 = 2;
pub const CHANGE: u8 = 3;
pub const NEWADDR: u8 = 0xc;
pub const DELADDR: u8 = 0xd;
pub const IFINFO: u8 = 0xe;

const UP: u32 = 0x1;
const GATEWAY: u32 = 0x2;
const HOST: u32 = 0x4;
const REJECT: u32 = 0x8;
const STATIC: u32 = 0x800;
const BLACKHOLE: u32 = 0x1000;
const SCOPED: u32 = 0x100_0000;
/// 邻居表项、由别的路由派生的、广播和组播的。它们很多，又不代表谁的设置。
const MINOR: u32 = 0x400 | 0x2_0000 | 0x40_0000 | 0x80_0000;

// 后面跟着哪些地址。
const DST: u32 = 1;
const GATE: u32 = 2;
const MASK: u32 = 4;
const IFP: u32 = 0x10;
const IFA: u32 = 0x20;

/// 回环网卡 lo0 的编号，它总是第一张。
const LO: u32 = 1;

const INET: u8 = 2;
const LINK: u8 = 18;
const INET6: u8 = 30;

/// 路由表里的一条。
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Entry {
    pub to: Prefix,
    /// 没有网关的是直连的。
    pub gate: Option<IpAddr>,
    /// 网卡编号。
    pub dev: u32,
    pub flags: u32,
}
impl Entry {
    /// 只对绑定了这张网卡的有效。
    pub fn scoped(&self) -> bool {
        self.flags & SCOPED != 0
    }
    pub fn dead(&self) -> bool {
        self.flags & (REJECT | BLACKHOLE) != 0
    }
    /// 是不是照这个去向加的。tun 是隧道网卡的编号。
    pub fn is(&self, via: &Via, tun: u32) -> bool {
        match via {
            Via::Tun(_) => self.dev == tun && !self.dead(),
            Via::Shut => self.dead(),
            Via::Here => !self.dead() && self.dev == LO,
            Via::Out(gate, dev) => !self.dead() && (self.gate, self.dev) == (*gate, *dev),
        }
    }
}

fn u32_at(b: &[u8], i: usize) -> u32 {
    b.get(i..i + 4).map_or(0, |x| u32::from_ne_bytes(x.try_into().unwrap()))
}
/// 从 at 开始的地址；苹果会截去末尾的零，超出的部分当作零。
fn octets<const N: usize>(a: &[u8], at: usize) -> [u8; N] {
    std::array::from_fn(|i| a.get(at + i).copied().unwrap_or(0))
}
/// 链路本地地址里可能夹着网卡编号。
fn plain(a: Ipv6Addr) -> Ipv6Addr {
    let mut s = a.segments();
    if a.is_unicast_link_local() {
        s[1] = 0;
    }
    s.into()
}
fn address(a: &[u8]) -> Option<IpAddr> {
    match *a.get(1)? {
        INET => Some(Ipv4Addr::from(octets(a, 4)).into()),
        INET6 => Some(plain(octets(a, 8).into()).into()),
        _ => None,
    }
}

/// 一条消息是什么：类型、标志、由哪个进程引起。只有路由的消息才有后两项。
pub fn kind(b: &[u8]) -> (u8, u32, u32) {
    (b.get(3).copied().unwrap_or(0), u32_at(b, 8), u32_at(b, 16))
}
/// 这条路由变了，值不值得理会。
pub fn matters(flags: u32) -> bool {
    flags & MINOR == 0
}

/// sysctl(NET_RT_DUMP) 的结果。不含 [`MINOR`] 的。
pub fn parse(mut b: &[u8]) -> Vec<Entry> {
    let mut out = vec![];
    while b.len() >= HEAD {
        let (len, flags, addrs) = (u16::from_ne_bytes([b[0], b[1]]) as usize, u32_at(b, 8), u32_at(b, 12));
        let dev = u16::from_ne_bytes([b[4], b[5]]) as u32;
        let Some(mut m) = b.get(HEAD..len) else { break };
        b = &b[len..];
        // 每个地址的第一个字节是长度，按 4 字节对齐；长度为 0 的仍占 4 字节。
        let mut next = |bit: u32| {
            if addrs & bit == 0 || m.is_empty() {
                return &m[..0];
            }
            let n = m[0] as usize;
            let (a, rest) = m.split_at(n.max(1).next_multiple_of(4).min(m.len()));
            m = rest;
            &a[..n.min(a.len())]
        };
        let (dst, via, mask) = (next(DST), next(GATE), next(MASK));
        let Some(to) = address(dst) else { continue };
        if flags & UP == 0 || !matters(flags) {
            continue;
        }
        let len = match to {
            _ if flags & HOST != 0 => 128,
            IpAddr::V4(_) => u32::from_be_bytes(octets(mask, 4)).leading_ones(),
            IpAddr::V6(_) => u128::from_be_bytes(octets(mask, 8)).leading_ones(),
        };
        let gate = if flags & GATEWAY != 0 { address(via) } else { None };
        out.push(Entry { to: Prefix::new(to, len as u8), gate, dev, flags });
    }
    out
}

/// 地址按 sockaddr_in、sockaddr_in6 的格式写，长度都是 4 的倍数。
fn put(m: &mut Vec<u8>, a: IpAddr, dev: u32) {
    match a {
        IpAddr::V4(a) => m.extend([&[16, INET, 0, 0][..], &a.octets(), &[0; 8]].concat()),
        IpAddr::V6(a) => {
            let scope = if a.is_unicast_link_local() { dev } else { 0 };
            m.extend([&[28, INET6, 0, 0, 0, 0, 0, 0][..], &a.octets(), &scope.to_ne_bytes()].concat())
        }
    }
}
/// 加或删一条路由的消息。bound：只对来源是隧道网卡的有效。
pub fn message(op: u8, to: &Prefix, via: &Via, tun: u32, bound: bool) -> Vec<u8> {
    let v4 = to.is_ipv4();
    let host = *to == Prefix::host(to.addr);
    let lo: IpAddr = if v4 { Ipv4Addr::LOCALHOST.into() } else { Ipv6Addr::LOCALHOST.into() };
    let (gate, dev, more) = match *via {
        Via::Tun(_) => (None, tun, 0),
        // 标明有网关，绑定了物理网卡的承载才不会撞上它：系统按网卡找路由时，会跳过经别的网卡的网关。
        Via::Shut => (Some(lo), 0, REJECT),
        // 不能标明有网关：绑定了本机地址的程序发给自己时，也会因此跳过它。
        Via::Here => (None, LO, 0),
        Via::Out(gate, dev) => (gate, dev, 0),
    };
    let mut flags = UP | STATIC | more;
    flags |= if gate.is_some() { GATEWAY } else { 0 } | if host { HOST } else { 0 } | if bound { SCOPED } else { 0 };
    let from = if let Via::Tun(from) = via { from.filter(|_| op == ADD) } else { None };
    let mut m = vec![0; HEAD];
    put(&mut m, to.addr, 0);
    // sockaddr_dl：只写网卡编号。
    let link = [&[20, LINK][..], &(dev as u16).to_ne_bytes(), &[0; 16]].concat();
    match gate {
        Some(a) => put(&mut m, a, dev),
        None => m.extend(&link),
    }
    let mut addrs = DST | GATE;
    if !host {
        addrs |= MASK;
        let ones = |max: u32| u128::MAX.checked_shl(max - to.len as u32).unwrap_or(0);
        put(&mut m, if v4 { Ipv4Addr::from(ones(32) as u32).into() } else { Ipv6Addr::from(ones(128)).into() }, 0);
    }
    if op == ADD && *via == Via::Here {
        // 不写明的话，系统会按目的地址认出隧道网卡，路由就加到它上面去了。
        addrs |= IFP | IFA;
        m.extend(&link);
        put(&mut m, lo, 0);
    }
    if let Some(a) = from {
        addrs |= IFA;
        put(&mut m, a, 0);
    }
    let len = m.len() as u16;
    m[..2].copy_from_slice(&len.to_ne_bytes());
    (m[2], m[3]) = (VERSION, op);
    if bound {
        m[4..6].copy_from_slice(&(tun as u16).to_ne_bytes());
    }
    m[8..12].copy_from_slice(&flags.to_ne_bytes());
    m[12..16].copy_from_slice(&addrs.to_ne_bytes());
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Prefix {
        s.parse().unwrap()
    }
    /// 写出来的消息和读到的格式相同，正好互相核对。
    #[test]
    fn reads_what_it_writes() {
        let gate = Some("192.168.1.1".parse().unwrap());
        let via6 = Some("fe80::1".parse().unwrap());
        let all = [
            (p("10.0.0.0/9"), Via::Tun(None), None, 7),
            (p("203.0.113.9"), Via::Tun(gate), None, 7),
            (p("2001:db8::/33"), Via::Tun(None), None, 7),
            (p("128.0.0.0/1"), Via::Shut, Some("127.0.0.1".parse().unwrap()), 0),
            (p("100.64.0.2"), Via::Here, None, LO),
            (p("8000::/1"), Via::Shut, Some("::1".parse().unwrap()), 0),
            (p("5.5.0.0/16"), Via::Out(gate, 4), gate, 4),
            (p("2606::/16"), Via::Out(via6, 4), via6, 4),
        ];
        let mut b = vec![];
        for (to, via, _, dev) in &all {
            let mut m = message(ADD, to, via, 7, false);
            m[4] = *dev as u8; // 内核答复时填上网卡
            b.extend(m);
        }
        let read = parse(&b);
        assert_eq!(read.len(), all.len());
        for (e, (to, via, gate, dev)) in read.iter().zip(&all) {
            assert_eq!((e.to, e.gate, e.dev), (*to, *gate, *dev));
            assert!(e.is(via, 7) && !e.is(&Via::Out(None, 9), 7) && !e.scoped(), "{e:?}");
        }
        let m = message(ADD, &p("0.0.0.0/0"), &Via::Tun(None), 7, true);
        assert!(parse(&m)[0].scoped() && parse(&m)[0].to.is_default() && kind(&m).0 == ADD);
    }
    /// 真机上 netstat -rn 列出的那几种，掩码末尾的零被截去。
    #[test]
    fn short_masks_and_neighbours() {
        let head = |flags: u32, addrs: u32, tail: &[u8]| {
            let mut m = vec![0; HEAD];
            m.extend(tail);
            let len = m.len() as u16;
            m[..2].copy_from_slice(&len.to_ne_bytes());
            m[4] = 4;
            m[8..12].copy_from_slice(&flags.to_ne_bytes());
            m[12..16].copy_from_slice(&addrs.to_ne_bytes());
            m
        };
        let v4 = |a: [u8; 4]| [&[16, 2, 0, 0][..], &a, &[0; 8]].concat();
        let link = [&[20, 18, 4, 0][..], &[0; 16]].concat();
        let default = head(UP | GATEWAY | STATIC, DST | GATE | MASK, &[v4([0; 4]), v4([192, 168, 1, 1]), vec![0; 4]].concat());
        let near = head(UP | STATIC, DST | GATE | MASK, &[v4([192, 168, 1, 0]), link.clone(), vec![7, 0, 0, 0, 255, 255, 255, 0]].concat());
        let neighbour = head(UP | HOST | 0x400, DST | GATE, &[v4([192, 168, 1, 7]), link].concat());
        let got = parse(&[default, near, neighbour, vec![1, 2, 3]].concat());
        let want = [("0.0.0.0/0", Some([192, 168, 1, 1].into())), ("192.168.1.0/24", None)];
        assert_eq!(got.iter().map(|e| (e.to, e.gate)).collect::<Vec<_>>(), want.map(|(a, g)| (p(a), g)));
        assert!(got.iter().all(|e| e.dev == 4));
    }
}
