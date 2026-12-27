//! IP 包的解析与改写：归类、截去填充、收紧 MSS、改接收窗口、分片、构造 ICMP 差错。
//!
//! 改写 TCP 字段时按 RFC 1624 增量更新校验和，因此包里的校验和必须已经填好：
//! 虚拟网卡交来的“部分校验和”大包要在切分之后再改。
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use wwg_base::Buf;

pub const ICMP: u8 = 1;
pub const TCP: u8 = 6;
pub const UDP: u8 = 17;
pub const ICMP6: u8 = 58;
/// IPv6 链路的最小 MTU。
pub const MIN6: usize = 1280;
/// 最多跳过这么多个 IPv6 扩展头，正常的包不超过两三个。
const EXTENSIONS: usize = 8;

/// 一个 IP 包的基本信息。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Info {
    pub src: IpAddr,
    pub dst: IpAddr,
    /// 跳过扩展头之后的协议号。
    pub proto: u8,
    /// 包长。之后的字节是填充。
    pub len: usize,
    /// 传输层头的位置，不超过 len。
    pub l4: usize,
    /// 是分片（包括第一片）。
    pub frag: bool,
    /// 是第二片或之后的分片：l4 处不是传输层头。
    pub tail: bool,
    /// 分片的标识：同一个数据报的各片相同。不是分片时没有意义。
    pub id: u32,
}

/// 流的标识。没有端口的协议，端口为 0；分片的协议号也为 0，同一数据报的各片因此总在同一条流里。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Flow {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub proto: u8,
    pub sport: u16,
    pub dport: u16,
}

fn be16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(*b.get(at..)?.first_chunk()?))
}
fn array<const N: usize>(b: &[u8], at: usize) -> Option<[u8; N]> {
    b.get(at..)?.first_chunk().copied()
}

/// 按 IP 头声明的长度截去尾部填充。不是 IP 包，或比声明的长度短时返回 None。
#[inline]
pub fn trim(pkt: &[u8]) -> Option<&[u8]> {
    let (n, least) = match pkt.first()? >> 4 {
        4 => (be16(pkt, 2)? as usize, 20),
        6 => (be16(pkt, 4)? as usize + 40, 40),
        _ => return None,
    };
    if n < least { None } else { pkt.get(..n) }
}

/// 解析 IP 包。头不完整或长度不一致时返回 None；从第 8 字节接上的 TCP 分片也是，
/// 正常的包不会这样切，只有想改写前一片里的标志来绕过防火墙的才会（RFC 1858）。
pub fn parse(pkt: &[u8]) -> Option<Info> {
    let pkt = trim(pkt)?;
    let len = pkt.len();
    if pkt[0] >> 4 == 4 {
        let l4 = (pkt[0] & 15) as usize * 4;
        if l4 < 20 || l4 > len {
            return None;
        }
        let f = be16(pkt, 6)?;
        if f & 0x1FFF == 1 && pkt[9] == TCP {
            return None;
        }
        let (src, dst) = (array::<4>(pkt, 12)?.into(), array::<4>(pkt, 16)?.into());
        return Some(Info { src, dst, proto: pkt[9], len, l4, frag: f & 0x3FFF != 0, tail: f & 0x1FFF != 0, id: be16(pkt, 4)? as u32 });
    }
    let (src, dst) = (array::<16>(pkt, 8)?.into(), array::<16>(pkt, 24)?.into());
    let mut i = Info { src, dst, proto: pkt[6], len, l4: 40, frag: false, tail: false, id: 0 };
    for _ in 0..EXTENSIONS {
        let n = match i.proto {
            0 | 43 | 60 => (*pkt.get(i.l4 + 1)? as usize + 1) * 8,
            51 => (*pkt.get(i.l4 + 1)? as usize + 2) * 4,
            44 => {
                let f = be16(pkt, i.l4 + 2)?;
                if f & 0xFFF8 == 8 && pkt[i.l4] == TCP {
                    return None;
                }
                (i.frag, i.tail) = (i.frag || f & 0xFFF9 != 0, f & 0xFFF8 != 0);
                i.id = u32::from_be_bytes(array(pkt, i.l4 + 4)?);
                8
            }
            _ => break,
        };
        i.proto = *pkt.get(i.l4)?;
        i.l4 += n;
        if i.l4 > len {
            return None;
        }
        if i.tail {
            break;
        }
    }
    Some(i)
}

impl Info {
    /// 源端口和目的端口。只有完整的 TCP、UDP 包才有。
    pub fn ports(&self, pkt: &[u8]) -> Option<(u16, u16)> {
        if self.frag || !matches!(self.proto, TCP | UDP) {
            return None;
        }
        let pkt = pkt.get(..self.len)?;
        Some((be16(pkt, self.l4)?, be16(pkt, self.l4 + 2)?))
    }
}

pub fn flow(pkt: &[u8]) -> Option<Flow> {
    let i = parse(pkt)?;
    let (sport, dport) = i.ports(pkt).unwrap_or((0, 0));
    // IPv6 的后续分片只写着可分片部分的第一个头，可能是扩展头，与第一片解析出的协议不同。
    Some(Flow { src: i.src, dst: i.dst, proto: if i.frag { 0 } else { i.proto }, sport, dport })
}

/// 按 16 位大端累加，奇数长度末尾补零。acc 是之前的累加值。
fn sum(b: &[u8], acc: u64) -> u64 {
    let (words, rest) = b.as_chunks::<2>();
    let last = rest.first().map_or(0, |x| (*x as u64) << 8);
    words.iter().fold(acc + last, |a, w| a + u16::from_be_bytes(*w) as u64)
}
fn finish(mut s: u64) -> u16 {
    while s >> 16 != 0 {
        s = (s & 0xFFFF) + (s >> 16);
    }
    !(s as u16)
}
/// 传输层校验和（TCP、UDP、ICMPv6）：伪头加内容。内容里校验和字段原有的值也计入，
/// 所以填写时先清零；核对时直接算，正确的包结果为 0。
pub fn checksum(src: IpAddr, dst: IpAddr, proto: u8, body: &[u8]) -> u16 {
    let s = match (src, dst) {
        (IpAddr::V4(a), IpAddr::V4(b)) => sum(&b.octets(), sum(&a.octets(), 0)),
        (IpAddr::V6(a), IpAddr::V6(b)) => sum(&b.octets(), sum(&a.octets(), 0)),
        _ => 0,
    };
    finish(sum(body, s + proto as u64 + body.len() as u64))
}

/// 重新计算传输层校验和（TCP、UDP、ICMPv6）。系统发给自己的包，常常没有算好就交出来。
pub fn seal(pkt: &mut [u8]) -> Option<()> {
    let i = parse(pkt).filter(|i| !i.frag)?;
    let at = i.l4
        + match i.proto {
            TCP => 16,
            UDP => 6,
            ICMP6 => 2,
            _ => return None,
        };
    pkt.get_mut(at..at + 2).filter(|_| at + 2 <= i.len)?.fill(0);
    let c = checksum(i.src, i.dst, i.proto, &pkt[i.l4..i.len]);
    // 0 与 0xffff 等价，而 UDP 用 0 表示没有校验和。
    pkt[at..at + 2].copy_from_slice(&if c == 0 { 0xffff } else { c }.to_be_bytes());
    Some(())
}

/// 把 pkt[at..at + 2] 改成 new，并更新 sum_at 处的校验和。base 是校验范围的起点：
/// 字段落在奇数位置时，它的两个字节分属两个 16 位字，要按交换后的值计算。
fn patch(pkt: &mut [u8], base: usize, sum_at: usize, at: usize, new: u16) -> Option<()> {
    let (old, check) = (be16(pkt, at)?, be16(pkt, sum_at)?);
    let turn = |x: u16| if (at - base) % 2 == 1 { x.swap_bytes() } else { x };
    let fixed = finish(!check as u64 + !turn(old) as u64 + turn(new) as u64);
    pkt[at..at + 2].copy_from_slice(&new.to_be_bytes());
    pkt[sum_at..sum_at + 2].copy_from_slice(&fixed.to_be_bytes());
    Some(())
}

/// TCP 头的位置。分片、截短的包返回 None。
fn tcp(pkt: &[u8]) -> Option<(Info, usize)> {
    // 先看协议号，绝大多数非 TCP 包不必往下解析。
    if pkt.first()? >> 4 == 4 && *pkt.get(9)? != TCP {
        return None;
    }
    let i = parse(pkt)?;
    (i.proto == TCP && !i.frag && i.l4 + 20 <= i.len).then_some((i, i.l4))
}

/// 找到类型在 kinds 里的第一个 TCP 选项。
fn option(pkt: &[u8], i: &Info, kinds: &[u8]) -> Option<usize> {
    let end = (i.l4 + (pkt[i.l4 + 12] >> 4) as usize * 4).min(i.len);
    let mut at = i.l4 + 20;
    while at < end {
        let n = match pkt[at] {
            0 => return None,
            1 => 1,
            kind => {
                let n = pkt[..end].get(at + 1).copied()? as usize;
                if n < 2 || at + n > end {
                    return None;
                }
                if kinds.contains(&kind) {
                    return Some(at);
                }
                n
            }
        };
        at += n;
    }
    None
}
/// 对报文段签名的选项：TCP MD5（RFC 2385）不覆盖其他选项，TCP-AO（RFC 5925）覆盖。
/// 改了签名覆盖的内容，对方就会丢弃。
const MD5: u8 = 19;
const AO: u8 = 29;

/// 收紧 TCP SYN 的 MSS，使对方发来的包不超过 mtu（隧道内层上限）。只减不增；返回是否改动。
/// 没有 MSS 选项时，对方按默认的 536 或 1,220 字节发，不必处理。带 TCP-AO 签名的不能改，靠 ICMP 差错收小。
pub fn clamp_mss(pkt: &mut [u8], mtu: usize) -> bool {
    clamp(pkt, mtu).is_some()
}
fn clamp(pkt: &mut [u8], mtu: usize) -> Option<()> {
    let (i, l4) = tcp(pkt)?;
    if pkt[l4 + 13] & 2 == 0 {
        return None;
    }
    let most = mtu.saturating_sub(if i.src.is_ipv4() { 40 } else { 60 }).min(u16::MAX as usize) as u16;
    let at = option(pkt, &i, &[2]).filter(|at| pkt[at + 1] == 4)?;
    if be16(pkt, at + 2)? <= most || option(pkt, &i, &[AO]).is_some() {
        return None;
    }
    patch(pkt, l4, l4 + 16, at + 2, most)
}

/// 把 TCP 接收窗口字段改成 window（原始的 16 位值，不含窗口放大）；返回是否改动。带签名的不改。
pub fn set_window(pkt: &mut [u8], window: u16) -> bool {
    let Some((i, l4)) = tcp(pkt) else { return false };
    be16(pkt, l4 + 14) != Some(window) && option(pkt, &i, &[MD5, AO]).is_none() && patch(pkt, l4, l4 + 16, l4 + 14, window).is_some()
}

/// 路由器可以替它分片：IPv4，且没有置 DF。
pub fn can_fragment(pkt: &[u8]) -> bool {
    pkt.len() >= 20 && pkt[0] >> 4 == 4 && pkt[6] & 0x40 == 0
}

/// 把超过 mtu 的 IPv4 包切成多片，每片前面加上 head（TAP 模式下为以太头，TUN 模式下为空），
/// 做成源符号交给 out。返回 false 表示不能切：不是合法的 IPv4 包、置了 DF，或 mtu 太小。
pub fn fragment(head: &[u8], pkt: &[u8], mtu: usize, mut out: impl FnMut(Buf)) -> bool {
    let Some(i) = parse(pkt) else { return false };
    if !can_fragment(pkt) {
        return false;
    }
    let mtu = mtu.min(crate::wire::ROOM.saturating_sub(head.len() + 2));
    let step = mtu.saturating_sub(i.l4) & !7;
    let (mut ip, body) = ([0u8; 60], &pkt[i.l4..i.len]);
    ip[..i.l4].copy_from_slice(&pkt[..i.l4]);
    let flags = u16::from_be_bytes([ip[6], ip[7]]); // 原包自己可能就是一片
    let start = (flags & 0x1FFF) as usize;
    if step == 0 || body.is_empty() || start + body.len() / 8 > 0x1FFF {
        return false;
    }
    for (k, part) in body.chunks(step).enumerate() {
        let last = (k + 1) * step >= body.len();
        let more = if last { flags & 0x2000 } else { 0x2000 };
        ip[2..4].copy_from_slice(&((i.l4 + part.len()) as u16).to_be_bytes());
        ip[6..8].copy_from_slice(&(more | (start + k * step / 8) as u16).to_be_bytes());
        ip[10..12].fill(0);
        let c = finish(sum(&ip[..i.l4], 0));
        ip[10..12].copy_from_slice(&c.to_be_bytes());
        let mut b = Buf::new();
        b.extend_from_slice(&((head.len() + i.l4 + part.len()) as u16).to_be_bytes());
        b.extend_from_slice(head);
        b.extend_from_slice(&ip[..i.l4]);
        b.extend_from_slice(part);
        out(b);
        if k == 0 {
            blank_options(&mut ip[20..i.l4]);
        }
    }
    true
}
/// 没有“复制”标志的选项只出现在第一片，后面的片里换成空操作，头长不变。
fn blank_options(o: &mut [u8]) {
    let mut at = 0;
    while at < o.len() && o[at] != 0 {
        let n = if o[at] == 1 { 1 } else { o.get(at + 1).map_or(1, |x| (*x as usize).max(2)) };
        let end = (at + n).min(o.len());
        if o[at] & 0x80 == 0 {
            o[at..end].fill(1);
        }
        at = end;
    }
}

/// 拒绝的原因。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// 没有到该网段的路由。
    NoRoute,
    /// 有路由，但对方不在线。
    Host,
    /// 策略不允许。
    Prohibited,
}

/// 包太大又不能分片：回给本机的 ICMP「需要分片」或 ICMPv6「包过大」，内容是一个 IP 包。
/// 不该回 ICMP 差错的包（差错报文、后续分片、组播等）返回 None。
/// IPv6 主机不接受小于 1,280 的值，所以不会写得更小。
pub fn too_big(pkt: &[u8], mtu: usize) -> Option<Buf> {
    let m = mtu.min(u16::MAX as usize) as u32;
    error(pkt, [(3, 4), (2, 0)], if pkt.first()? >> 4 == 4 { m } else { m.max(MIN6 as u32) })
}

/// 送不出去：回给本机的 ICMP 不可达。返回 None 的情形同 `too_big`。
pub fn unreachable(pkt: &[u8], why: Refusal) -> Option<Buf> {
    let codes = match why {
        Refusal::NoRoute => [(3, 0), (1, 0)],
        Refusal::Host => [(3, 1), (1, 3)],
        Refusal::Prohibited => [(3, 13), (1, 1)],
    };
    error(pkt, codes, 0)
}

/// codes：IPv4、IPv6 各自的类型和代码。源地址用原包的目的地址：它一定经隧道路由，
/// 不会被反向路径检查丢弃。
fn error(pkt: &[u8], codes: [(u8, u8); 2], value: u32) -> Option<Buf> {
    let i = parse(pkt)?;
    if i.tail || i.src.is_unspecified() || i.src.is_multicast() || is_group(i.dst) {
        return None;
    }
    let kind = pkt.get(i.l4).copied();
    let mut b = Buf::new();
    match (i.src, i.dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            // 不对差错报文回差错：只有询问和应答类的 ICMP 才回。
            if i.proto == ICMP && !matches!(kind, Some(0 | 8 | 13..=18)) {
                return None;
            }
            let quote = &pkt[..i.len.min(576 - 28)];
            b.extend_from_slice(&[0x45, 0xC0, 0, 0, 0, 0, 0x40, 0, 64, ICMP, 0, 0]);
            b.extend_from_slice(&dst.octets());
            b.extend_from_slice(&src.octets());
            b[2..4].copy_from_slice(&(28 + quote.len() as u16).to_be_bytes());
            let c = finish(sum(&b, 0));
            b[10..12].copy_from_slice(&c.to_be_bytes());
            icmp(&mut b, codes[0], value, quote);
            let c = finish(sum(&b[20..], 0));
            b[22..24].copy_from_slice(&c.to_be_bytes());
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            if i.proto == ICMP6 && kind.is_none_or(|k| k < 128) {
                return None;
            }
            let quote = &pkt[..i.len.min(MIN6 - 48)];
            head6(&mut b, ICMP6, 64, dst, src, 8 + quote.len());
            icmp(&mut b, codes[1], value, quote);
            seal6(&mut b);
        }
        _ => return None,
    }
    Some(b)
}
fn icmp(b: &mut Buf, (kind, code): (u8, u8), value: u32, quote: &[u8]) {
    b.extend_from_slice(&[kind, code, 0, 0]);
    b.extend_from_slice(&value.to_be_bytes());
    b.extend_from_slice(quote);
}

/// 一个 UDP 包，从 IP 头开始。两端的地址族不同或者放不下时返回 None。
pub fn datagram(src: SocketAddr, dst: SocketAddr, data: &[u8]) -> Option<Buf> {
    if data.len() > 1500 - 48 {
        return None;
    }
    let len = 8 + data.len();
    let mut b = Buf::new();
    match (src.ip(), dst.ip()) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            b.extend_from_slice(&[0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, UDP, 0, 0]);
            b.extend_from_slice(&s.octets());
            b.extend_from_slice(&d.octets());
            b[2..4].copy_from_slice(&(20 + len as u16).to_be_bytes());
            let c = finish(sum(&b, 0));
            b[10..12].copy_from_slice(&c.to_be_bytes());
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => head6(&mut b, UDP, 64, s, d, len),
        _ => return None,
    }
    let at = b.len();
    for x in [src.port(), dst.port(), len as u16, 0] {
        b.extend_from_slice(&x.to_be_bytes());
    }
    b.extend_from_slice(data);
    // 0 表示没有校验和，算出 0 时写成等价的全一。
    let c = match checksum(src.ip(), dst.ip(), UDP, &b[at..]) {
        0 => 0xFFFF,
        c => c,
    };
    b[at + 6..at + 8].copy_from_slice(&c.to_be_bytes());
    Some(b)
}

/// 把一个 TCP 包送回它来的方向：两端的地址对调，端口由 ports 给出。校验和跟着改。
pub fn bounce(pkt: &mut [u8], ports: impl FnOnce(u16, u16) -> (u16, u16)) -> bool {
    let Some((i, l4)) = tcp(pkt) else { return false };
    let Some((from, to)) = i.ports(pkt) else { return false };
    let (at, n) = if i.src.is_ipv4() { (12, 4) } else { (8, 16) };
    let (a, b) = pkt[at..at + 2 * n].split_at_mut(n);
    a.swap_with_slice(b); // 和不变，两处校验和都不用改
    let new = ports(from, to);
    patch(pkt, l4, l4 + 16, l4, new.0).and_then(|()| patch(pkt, l4, l4 + 16, l4 + 2, new.1)).is_some()
}

/// 组播地址或 IPv4 受限广播地址。子网广播地址要靠路由表判断。
pub fn is_group(a: IpAddr) -> bool {
    a.is_multicast() || a == IpAddr::V4(Ipv4Addr::BROADCAST)
}

/// 写入 IPv6 头。
pub(crate) fn head6(b: &mut Buf, proto: u8, hops: u8, src: Ipv6Addr, dst: Ipv6Addr, len: usize) {
    b.extend_from_slice(&[0x60, 0, 0, 0]);
    b.extend_from_slice(&(len as u16).to_be_bytes());
    b.extend_from_slice(&[proto, hops]);
    b.extend_from_slice(&src.octets());
    b.extend_from_slice(&dst.octets());
}
/// 填写没有扩展头的 ICMPv6 包的校验和，原字段为零。
pub(crate) fn seal6(ip: &mut [u8]) {
    let Some(i) = parse(ip) else { return };
    let c = checksum(i.src, i.dst, ICMP6, &ip[40..i.len]);
    ip[42..44].copy_from_slice(&c.to_be_bytes());
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use wwg_base::Rng;

    /// 做一个带正确校验和的包。
    pub fn make(src: &str, dst: &str, proto: u8, body: &[u8]) -> Vec<u8> {
        let (src, dst): (IpAddr, IpAddr) = (src.parse().unwrap(), dst.parse().unwrap());
        let mut p = vec![];
        match (src, dst) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                p.extend([0x45, 0, 0, 0, 0x12, 0x34, 0, 0, 64, proto, 0, 0]);
                p.extend(a.octets());
                p.extend(b.octets());
                p[2..4].copy_from_slice(&(20 + body.len() as u16).to_be_bytes());
                let c = finish(sum(&p, 0));
                p[10..12].copy_from_slice(&c.to_be_bytes());
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                p.extend([0x60, 0, 0, 0]);
                p.extend((body.len() as u16).to_be_bytes());
                p.extend([proto, 64]);
                p.extend(a.octets());
                p.extend(b.octets());
            }
            _ => unreachable!(),
        }
        let at = p.len();
        p.extend_from_slice(body);
        let sum_at = match proto {
            TCP => Some(16),
            UDP => Some(6),
            ICMP6 => Some(2),
            _ => None,
        };
        if let Some(k) = sum_at {
            p[at + k..at + k + 2].fill(0);
            let c = checksum(src, dst, proto, &p[at..]);
            p[at + k..at + k + 2].copy_from_slice(&c.to_be_bytes());
        }
        p
    }
    pub fn segment(flags: u8, options: &[u8], data: &[u8]) -> Vec<u8> {
        assert_eq!(options.len() % 4, 0);
        let mut t = vec![0x1F, 0x90, 0, 80, 1, 2, 3, 4, 5, 6, 7, 8, (5 + options.len() as u8 / 4) << 4, flags, 0x20, 0, 0, 0, 0, 0];
        t.extend_from_slice(options);
        t.extend_from_slice(data);
        t
    }
    fn valid(p: &[u8]) -> bool {
        let i = parse(p).unwrap();
        checksum(i.src, i.dst, i.proto, &p[i.l4..i.len]) == 0
    }
    const V4: (&str, &str) = ("100.64.0.1", "100.64.0.2");
    const V6: (&str, &str) = ("fd00::1", "fd00::2");

    /// 期望值由另外的实现算出，并经 tcpdump 核对。
    #[test]
    fn known_checksums() {
        let head = [0x45, 0, 0, 0x73, 0, 0, 0x40, 0, 0x40, 17, 0, 0, 0xC0, 0xA8, 0, 1, 0xC0, 0xA8, 0, 0xC7];
        assert_eq!(finish(sum(&head, 0)), 0xB861);
        let mut syn = vec![0x1F, 0x90, 0, 80, 0, 0, 0, 1, 0, 0, 0, 0, 0x60, 2, 0x20, 0, 0, 0, 0, 0, 2, 4, 5, 0x8C];
        assert_eq!(checksum("fd09::1".parse().unwrap(), "fd09::2".parse().unwrap(), TCP, &syn), 0x5E57);
        syn[16..18].copy_from_slice(&[0x5E, 0x57]);
        let mut p = make("fd09::1", "fd09::2", TCP, &syn);
        assert!(clamp_mss(&mut p, 1300) && set_window(&mut p, 777));
        assert_eq!(be16(&p, 56), Some(0x7C02));
    }

    #[test]
    fn seals() {
        let udp = [0, 53, 1, 0, 0, 11, 7, 7, 1, 2, 3];
        for ((a, b), proto, body) in [(V4, UDP, &udp[..]), (V6, UDP, &udp), (V6, TCP, &segment(2, &[], b"x")), (V6, ICMP6, &[128, 0, 9, 9, 0, 1, 0, 2])] {
            let mut p = make(a, b, proto, body);
            p.extend([7; 5]); // 填充不算
            assert!(seal(&mut p).is_some());
            let i = parse(&p).unwrap();
            assert_eq!(checksum(i.src, i.dst, proto, &p[i.l4..i.len]), 0);
        }
        // 太短的、分片的不动
        let mut short = make(V6.0, V6.1, 59, &udp[..6]);
        short[6] = UDP;
        assert!(seal(&mut short).is_none());
        assert!(seal(&mut make(V6.0, V6.1, 44, &[&[UDP, 0, 0, 1, 0, 0, 0, 1][..], &udp].concat())).is_none());
    }

    #[test]
    fn parse_and_trim() {
        let mut p = make(V4.0, V4.1, UDP, &[0, 53, 1, 0, 0, 12, 0, 0, 1, 2, 3, 4]);
        let n = p.len();
        p.extend([0; 30]);
        assert_eq!(trim(&p).unwrap().len(), n);
        let i = parse(&p).unwrap();
        assert_eq!((i.proto, i.len, i.l4, i.frag), (UDP, 32, 20, false));
        let f = flow(&p).unwrap();
        assert_eq!((f.sport, f.dport, f.src.to_string()), (53, 256, V4.0.to_string()));
        assert!(trim(&p[..n - 1]).is_none() && parse(&p[..10]).is_none() && parse(&[]).is_none());
        // 分片不看端口
        p[6] = 0x20;
        assert_eq!(flow(&p).unwrap().sport, 0);
        // IPv6：逐跳选项 + 目的选项 + 分片头 + UDP
        let mut body = vec![60, 0, 1, 4, 0, 0, 0, 0, 44, 1];
        body.extend([0; 14]);
        body.extend([UDP, 0, 0, 0, 0, 0, 0, 1]);
        body.extend([0, 53, 1, 0, 0, 8, 0, 0]);
        let p = make(V6.0, V6.1, 0, &body);
        let i = parse(&p).unwrap();
        assert_eq!((i.proto, i.l4, i.len, i.frag, i.tail), (UDP, 40 + 32, 80, false, false)); // 偏移 0 且没有后续，等于没有分片
        assert_eq!(i.ports(&p), Some((53, 256)));
        let mut q = p.clone();
        q[40 + 24 + 3] = 1;
        assert_eq!((parse(&q).unwrap().frag, i.ports(&q).is_some(), flow(&q).unwrap().sport), (true, true, 0));
        // 分片从扩展头开始：第一片能看到 UDP，后一片只写着扩展头，仍是同一条流
        let piece = |offset: u8, body: &[u8]| make(V6.0, V6.1, 44, &[&[60, 0, 0, offset, 0, 0, 0, 1][..], body].concat());
        let (a, b) = (piece(1, &[UDP, 0, 1, 4, 0, 0, 0, 0, 0, 53, 1, 0, 0, 16, 0, 0]), piece(16, &[0; 8]));
        assert_eq!((parse(&a).unwrap().proto, parse(&b).unwrap().proto), (UDP, 60));
        assert_eq!(flow(&a), flow(&b));
        // 头超出包长
        let mut q = p.clone();
        q[41] = 200;
        assert!(parse(&q).is_none());
        // 扩展头太多：停下，不会一直解析
        let long = [[0u8; 8]; 20].concat();
        assert_eq!(parse(&make(V6.0, V6.1, 0, &long)).unwrap().l4, 40 + 8 * EXTENSIONS);
    }

    #[test]
    fn mss_all_layouts() {
        // MSS 选项在偶数和奇数位置，前面有别的选项，后面有结束符
        let cases: [&[u8]; 4] = [
            &[2, 4, 5, 180],
            &[1, 2, 4, 5, 180, 1, 1, 1],
            &[1, 1, 8, 10, 1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 4, 35, 0, 0, 0, 0],
            &[4, 2, 3, 3, 7, 2, 4, 255, 255, 1, 1, 0],
        ];
        for (src, dst) in [V4, V6] {
            for o in cases {
                for flags in [2u8, 0x12] {
                    let mut p = make(src, dst, TCP, &segment(flags, o, b"x"));
                    assert!(valid(&p) && clamp_mss(&mut p, 1300));
                    let want = make(
                        src,
                        dst,
                        TCP,
                        &segment(
                            flags,
                            &{
                                let mut o = o.to_vec();
                                let k = o.windows(2).position(|w| w == [2, 4]).unwrap();
                                o[k + 2..k + 4].copy_from_slice(&(if src == V4.0 { 1260u16 } else { 1240 }).to_be_bytes());
                                o
                            },
                            b"x",
                        ),
                    );
                    assert_eq!(p, want); // 与重算的校验和逐字节一致
                    assert!(!clamp_mss(&mut p, 1300) && !clamp_mss(&mut p, 1420)); // 只减不增
                }
            }
            let mut p = make(src, dst, TCP, &segment(0x10, cases[0], b""));
            assert!(!clamp_mss(&mut p, 1300)); // 不是 SYN
            for bad in [&[2u8, 0, 5, 180][..], &[2, 9, 5, 180], &[0, 2, 4, 9], &[1, 1, 1, 2], &[1, 1, 2, 4], &[]] {
                let mut p = make(src, dst, TCP, &segment(2, bad, b""));
                assert!(!clamp_mss(&mut p, 500));
            }
        }
        // 选项长度超出包尾
        let mut p = make(V4.0, V4.1, TCP, &segment(2, &[], b""));
        p[20 + 12] = 0xF0;
        assert!(!clamp_mss(&mut p, 500));
    }

    #[test]
    fn incremental_checksum_matches_full() {
        let mut rng = Rng(7);
        for k in 0..200_000u32 {
            let mut p = make(V4.0, V4.1, TCP, &segment(0x10, &[], &k.to_be_bytes()[(k % 4) as usize..]));
            let w = match k % 4 {
                0 => 0,
                1 => 0xFFFF,
                _ => rng.next() as u16,
            };
            if k % 3 > 0 {
                set_window(&mut p, if k % 3 == 1 { 0 } else { 0xFFFF }); // 原值也取两端的边界
            }
            set_window(&mut p, w);
            assert_eq!(be16(&p, 34), Some(w));
            let mut full = p.clone();
            full[36..38].fill(0);
            let c = checksum(V4.0.parse().unwrap(), V4.1.parse().unwrap(), TCP, &full[20..]);
            full[36..38].copy_from_slice(&c.to_be_bytes());
            assert_eq!(p, full);
        }
        // 校验和恰好为零：写成 0 或 0xFFFF 都有人用，改写后都要仍然有效
        for old in [0u16, 1, 0xFFFF] {
            let mut t = segment(0x10, &[], &[0, 0]);
            t[14..16].copy_from_slice(&old.to_be_bytes());
            let c = be16(&make(V4.0, V4.1, TCP, &t), 36).unwrap();
            t[20..22].copy_from_slice(&c.to_be_bytes());
            for zero in [0u16, 0xFFFF] {
                for new in [0, 1, 0x1234, 0xFFFF] {
                    let mut p = make(V4.0, V4.1, TCP, &t);
                    assert_eq!(be16(&p, 36), Some(0));
                    p[36..38].copy_from_slice(&zero.to_be_bytes());
                    set_window(&mut p, new);
                    assert!(valid(&p), "{old:x} {new:x} {zero:x}");
                }
            }
        }
        let mut p = make(V6.0, V6.1, UDP, &[0; 20]);
        assert!(!set_window(&mut p, 5));
        let mut p = make(V6.0, V6.1, TCP, &segment(0x10, &[], b"abc"));
        assert!(set_window(&mut p, 5) && valid(&p) && !set_window(&mut p, 5));
    }

    /// 带签名的报文段，改了签名覆盖的内容就会被对方丢弃。MD5 不覆盖选项，MSS 仍可收紧。
    #[test]
    fn bounced() {
        for (a, b) in [V4, V6] {
            let mut p = make(a, b, TCP, &segment(2, &[2, 4, 5, 180], b"hello"));
            assert!(bounce(&mut p, |from, to| (from + to, 777)) && valid(&p));
            let i = parse(&p).unwrap();
            assert_eq!((i.src.to_string(), i.dst.to_string(), i.ports(&p)), (b.into(), a.into(), Some((8080 + 80, 777))));
            assert!(!bounce(&mut make(a, b, UDP, &[0, 53, 1, 0, 0, 12, 0, 0, 1, 2, 3, 4]), |x, y| (x, y)));
        }
    }

    #[test]
    fn signed_segments_are_left_alone() {
        let sign = |kind: u8| [&[1, 1, kind, 18][..], &[7; 16], &[2, 4, 5, 180]].concat();
        for (kind, clamped) in [(MD5, true), (AO, false)] {
            let p = make(V4.0, V4.1, TCP, &segment(2, &sign(kind), b""));
            let mut q = p.clone();
            assert!(!set_window(&mut q, 5) && q == p);
            assert_eq!(clamp_mss(&mut q, 1300), clamped);
            assert!(valid(&q) && (q == p) != clamped);
        }
        let mut p = make(V4.0, V4.1, TCP, &segment(0x10, &[1, 1, 8, 10, 19, 29, 19, 29, 0, 0, 0, 0], b""));
        assert!(set_window(&mut p, 5) && valid(&p)); // 只是时间戳里恰好有这些数
    }

    #[test]
    fn fragments_reassemble() {
        let mut rng = Rng(3);
        for round in 0..500 {
            let data: Vec<u8> = (0..rng.below(4000) + 1).map(|_| rng.next() as u8).collect();
            let mut p = make(V4.0, V4.1, 99, &data);
            if round % 2 == 1 {
                // 带选项：不复制的记录路由，和要复制的宽松源路由
                let o = [7u8, 7, 4, 0, 0, 0, 0, 0x83, 3, 4, 1, 0];
                p.splice(20..20, o);
                p[0] = 0x48;
                let n = p.len() as u16;
                p[2..4].copy_from_slice(&n.to_be_bytes());
            }
            let hl = (p[0] & 15) as usize * 4;
            if round % 5 == 0 {
                p[6..8].copy_from_slice(&(0x2000u16 | 100).to_be_bytes()); // 原包已经是中间的一片
            }
            let (base, more) = if round % 5 == 0 { (800, true) } else { (0, false) };
            let mtu = 100 + rng.below(1400) as usize;
            let (mut got, mut end) = (vec![], false);
            assert!(fragment(b"head", &p, mtu, |b| {
                assert_eq!(b.len(), 2 + be16(&b, 0).unwrap() as usize);
                assert_eq!(&b[2..6], b"head");
                let f = &b[6..];
                assert!(f.len() <= mtu && !end);
                assert_eq!((finish(sum(&f[..hl], 0)), f.len()), (0, be16(f, 2).unwrap() as usize));
                let w = be16(f, 6).unwrap();
                assert_eq!((w & 0x1FFF) as usize * 8, base + got.len());
                end = w & 0x2000 == 0;
                if hl > 20 {
                    let first = [7u8, 7, 4, 0, 0, 0, 0, 0x83, 3, 4, 1, 0];
                    let later = [1u8, 1, 1, 1, 1, 1, 1, 0x83, 3, 4, 1, 0];
                    assert_eq!(f[20..32], if got.is_empty() { first } else { later });
                }
                got.extend_from_slice(&f[hl..]);
            }));
            assert_eq!((got, end), (data, !more));
        }
        let mut p = make(V4.0, V4.1, 99, &[0; 2000]);
        assert!(can_fragment(&p));
        assert!(!fragment(&[], &p, 27, |_| panic!()));
        p[6] = 0x40;
        assert!(!can_fragment(&p) && !fragment(&[], &p, 1000, |_| panic!()));
        p[6..8].copy_from_slice(&0x1FFFu16.to_be_bytes());
        assert!(!fragment(&[], &p, 1000, |_| panic!())); // 偏移会超过上限
        assert!(!fragment(&[], &make(V6.0, V6.1, 99, &[0; 2000]), 1000, |_| panic!()));
    }

    #[test]
    fn icmp_errors() {
        let p = make(V4.0, V4.1, UDP, &[0; 1400]);
        let e = too_big(&p, 1300).unwrap();
        let i = parse(&e).unwrap();
        assert_eq!((i.src.to_string(), i.dst.to_string(), i.len, i.proto), (V4.1.into(), V4.0.into(), 576, ICMP));
        assert_eq!((finish(sum(&e[..20], 0)), finish(sum(&e[20..], 0))), (0, 0));
        assert_eq!((e[20], e[21], be16(&e, 26)), (3, 4, Some(1300)));
        assert_eq!(e[28..], p[..548]);
        assert!(too_big(&e, 1300).is_none()); // 不对差错报文回差错
        let p = make(V6.0, V6.1, TCP, &segment(0x10, &[], &[0; 1400]));
        let e = too_big(&p, 1300).unwrap();
        assert!(valid(&e) && e.len() == 1280);
        assert_eq!((e[40], e[41], &e[44..48], &e[48..]), (2, 0, &1300u32.to_be_bytes()[..], &p[..1232]));
        assert!(unreachable(&e, Refusal::Host).is_none());
        assert_eq!(too_big(&p, 900).unwrap()[44..48], 1280u32.to_be_bytes());
        for (why, a, b) in [(Refusal::NoRoute, 0, 0), (Refusal::Host, 1, 3), (Refusal::Prohibited, 13, 1)] {
            let e = unreachable(&make(V4.0, V4.1, ICMP, &[8, 0, 0, 0]), why).unwrap();
            assert_eq!((e[20], e[21], finish(sum(&e[20..], 0))), (3, a, 0));
            let e = unreachable(&make(V6.0, V6.1, ICMP6, &[128, 0, 0, 0]), why).unwrap();
            assert_eq!((e[40], e[41], valid(&e)), (1, b, true));
        }
        // 组播、未指定的源、后续分片都不回
        assert!(too_big(&make(V4.0, "224.0.0.251", UDP, &[0; 8]), 100).is_none());
        assert!(too_big(&make(V4.0, "255.255.255.255", UDP, &[0; 8]), 100).is_none());
        assert!(too_big(&make("::", V6.1, UDP, &[0; 8]), 100).is_none());
        let mut p = make(V4.0, V4.1, UDP, &[0; 8]);
        p[7] = 1;
        assert!(too_big(&p, 100).is_none());
    }

    /// 全随机的字节，和改动了几个字节的正常包。
    #[test]
    fn random_bytes() {
        let mut rng = Rng(11);
        let seeds = [
            make(V4.0, V4.1, TCP, &segment(2, &[1, 2, 4, 5, 180, 3, 3, 7], b"abc")),
            make(V6.0, V6.1, TCP, &segment(2, &[1, 2, 4, 5, 180, 3, 3, 7], b"abc")),
            make(V6.0, V6.1, 0, &[[44, 0, 1, 4, 0, 0, 0, 0], [6, 0, 0, 0, 0, 0, 0, 1], [0; 8], [0; 8], [0; 8]].concat()),
        ];
        for k in 0..400_000usize {
            let mut p = if k % 4 == 3 {
                let mut p: Vec<u8> = (0..rng.below(120)).map(|_| rng.next() as u8).collect();
                if let Some(x) = p.first_mut() {
                    *x = if rng.below(2) == 0 { 0x40 | *x & 15 } else { 0x60 };
                }
                p
            } else {
                let mut p = seeds[k % 4].clone();
                for _ in 0..1 + rng.below(4) {
                    let at = rng.below(p.len() as u64) as usize;
                    p[at] = rng.next() as u8;
                }
                p.truncate(rng.below(p.len() as u64 * 2) as usize);
                p
            };
            if let Some(i) = parse(&p) {
                assert!(i.l4 <= i.len && i.len <= p.len());
            }
            flow(&p);
            let n = p.len();
            clamp_mss(&mut p, rng.below(1500) as usize);
            set_window(&mut p, rng.next() as u16);
            bounce(&mut p, |a, b| (b, a));
            assert_eq!(p.len(), n);
            too_big(&p, rng.below(1500) as usize);
            unreachable(&p, Refusal::NoRoute);
            fragment(&[0; 14], &p, rng.below(200) as usize, |b| assert!(b.len() <= 216));
        }
    }
}
