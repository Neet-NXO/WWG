//! 分段卸载：把网卡交来的大包切成源符号，把写回的相邻 TCP 段合并成大包。不做 I/O，不分平台。
//!
//! 大包前面有 10 字节的 virtio_net_hdr，说明校验和从哪里算起、每段多长；多字节字段用本机字节序。
use wwg_base::{Buf, warm};

pub const VNET: usize = 10;
/// 一个 `Buf` 能放下的最长的包。
pub const MAX: usize = Buf::RX_LEN - 8;
/// 同时最多合并多少条流。
pub const SLOTS: usize = 8;

const TCP: u8 = 6;
const UDP: u8 = 17;
const FIN: u8 = 1;
const SYN: u8 = 2;
const RST: u8 = 4;
const PSH: u8 = 8;
const ACK: u8 = 16;
const URG: u8 = 32;
const ECE: u8 = 64;
const CWR: u8 = 128;

// ---- 校验和 ----
// 反码和与字节序无关：按本机字节序累加，折叠后原样写回即可。

/// 每次 8 字节，高低两半分别累加；这种写法编译器能展开成整个向量寄存器。
#[inline(always)]
fn add(s: u64, w: [u8; 8]) -> u64 {
    let w = u64::from_ne_bytes(w);
    s + (w & 0xffff_ffff) + (w >> 32)
}
#[inline(always)]
fn tail(r: &[u8]) -> u64 {
    if r.is_empty() {
        return 0;
    }
    let mut w = [0; 8];
    w[..r.len()].copy_from_slice(r);
    add(0, w)
}
#[inline(always)]
fn sum_with(b: &[u8]) -> u64 {
    let (w, r) = b.as_chunks::<8>();
    w.iter().fold(tail(r), |s, w| add(s, *w))
}
#[inline(always)]
fn copy_sum_with(dst: &mut [u8], src: &[u8]) -> u64 {
    let ((d, dr), (s, sr)) = (dst.as_chunks_mut::<8>(), src.as_chunks::<8>());
    let mut sum = tail(sr);
    for (d, s) in d.iter_mut().zip(s) {
        *d = *s;
        sum = add(sum, *s);
    }
    dr.copy_from_slice(sr);
    sum
}
// 写法与上面相同，只是允许编译器用 256 位指令；基线的 SSE2 慢一倍。
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
fn sum_avx2(b: &[u8]) -> u64 {
    sum_with(b)
}
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
fn copy_sum_avx2(dst: &mut [u8], src: &[u8]) -> u64 {
    copy_sum_with(dst, src)
}

/// 反码和，未折叠。b 不超过几百 MB 就不会溢出。
pub fn sum(b: &[u8]) -> u64 {
    #[cfg(target_arch = "x86_64")]
    if b.len() >= 128 && std::is_x86_feature_detected!("avx2") {
        // 安全性：刚确认过本机支持 AVX2。
        return unsafe { sum_avx2(b) };
    }
    sum_with(b)
}
/// 复制并同时求和。两者长度必须相同。
pub fn copy_sum(dst: &mut [u8], src: &[u8]) -> u64 {
    assert_eq!(dst.len(), src.len());
    #[cfg(target_arch = "x86_64")]
    if src.len() >= 128 && std::is_x86_feature_detected!("avx2") {
        // 安全性：同上。
        return unsafe { copy_sum_avx2(dst, src) };
    }
    copy_sum_with(dst, src)
}
/// 折叠成 16 位，本机字节序。
pub fn fold(s: u64) -> u16 {
    let s = (s >> 32) + (s & 0xffff_ffff);
    (0..3).fold(s, |s, _| (s >> 16) + (s & 0xffff)) as u16
}
/// 由反码和得到要写入的校验和。0 写成 0xffff：两者等价，而 UDP 用 0 表示没有校验和。
fn finish(s: u64) -> [u8; 2] {
    match !fold(s) {
        0 => [0xff; 2],
        c => c.to_ne_bytes(),
    }
}

// ---- 包头 ----

fn be16(b: &[u8], i: usize) -> usize {
    u16::from_be_bytes([b[i], b[i + 1]]) as usize
}
fn put16(b: &mut [u8], i: usize, v: usize) {
    b[i..i + 2].copy_from_slice(&(v as u16).to_be_bytes());
}
fn be32(b: &[u8], i: usize) -> u32 {
    u32::from_be_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}

/// 各层的位置，都已核对在包内。
#[derive(Clone, Copy, Default, PartialEq)]
struct Head {
    l3: usize,
    l4: usize,
    /// 负载的起点。传输层不是 TCP、UDP 时等于 l4。
    end: usize,
    v6: bool,
    proto: u8,
}
impl Head {
    /// 不是 IP、是 IP 分片、头部不完整时返回 None。IPv6 带路由扩展头时也是：伪首部要用最终的目的地址。
    fn parse(p: &[u8], eth: bool) -> Option<Head> {
        let mut l3 = 0;
        if eth {
            l3 = 14;
            // 最多两层 VLAN 标签。
            while l3 < 22 && p.len() >= l3 && matches!(be16(p, l3 - 2), 0x8100 | 0x88a8) {
                l3 += 4;
            }
        }
        let q = p.get(l3..)?;
        let v6 = match q.first()? >> 4 {
            4 => false,
            6 => true,
            _ => return None,
        };
        if q.len() < if v6 { 40 } else { 20 } || eth && be16(p, l3 - 2) != if v6 { 0x86dd } else { 0x0800 } {
            return None;
        }
        let (mut at, mut proto) = ((q[0] & 15) as usize * 4, q[9]);
        if v6 {
            (at, proto) = (40, q[6]);
            // 逐跳选项和目的选项可以跳过；其余扩展头（路由、分片）不认。
            for _ in 0..4 {
                if proto == 0 || proto == 60 {
                    let x = q.get(at..at + 2)?;
                    (at, proto) = (at + 8 + x[1] as usize * 8, x[0]);
                }
            }
            if matches!(proto, 0 | 43 | 44 | 60) {
                return None;
            }
        } else if at < 20 || be16(q, 6) & 0x3fff != 0 {
            return None;
        }
        let head = match proto {
            TCP => {
                let n = (q.get(at + 12)? >> 4) as usize * 4;
                if n < 20 {
                    return None;
                }
                n
            }
            UDP => 8,
            _ => 0,
        };
        let h = Head { l3, l4: l3 + at, end: l3 + at + head, v6, proto };
        (h.end <= p.len()).then_some(h)
    }
    /// 伪首部的反码和，len 为传输层的长度。
    fn pseudo(&self, p: &[u8], len: usize) -> u64 {
        let a = if self.v6 { self.l3 + 8..self.l3 + 40 } else { self.l3 + 12..self.l3 + 20 };
        sum_with(&p[a]) + (self.proto as u16).to_be() as u64 + (len as u32).to_be() as u64
    }
    /// 传输层校验和是否正确；data 是负载的反码和。
    fn valid(&self, p: &[u8], data: u64) -> bool {
        fold(data + sum_with(&p[self.l4..self.end]) + self.pseudo(p, p.len() - self.l4)) == 0xffff
    }
    /// 按包的实际长度填写 IP 头里的长度和校验和。
    fn set_len(&self, p: &mut [u8]) {
        let len = p.len() - self.l3;
        if self.v6 {
            return put16(p, self.l3 + 4, len - 40);
        }
        let q = &mut p[self.l3..self.l4];
        put16(q, 2, len);
        q[10..12].fill(0);
        let c = finish(sum_with(q));
        q[10..12].copy_from_slice(&c);
    }
}

// ---- 读：切开 ----

/// 一个包要怎样切。
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Cut {
    /// 普通包，校验和已经完整。
    Whole,
    /// TCP 大包，每段负载的长度。校验和还没有填。
    Tcp(usize),
    /// UDP 大包，每个数据报负载的长度。校验和还没有填。
    Udp(usize),
}

/// 解析 virtio 头，补全普通包的校验和。头部与内容对不上时返回 None，应丢弃。
pub fn open(raw: &mut [u8]) -> Option<(Cut, &mut [u8])> {
    let (h, p) = raw.split_first_chunk_mut::<VNET>()?;
    let at = |i: usize| u16::from_ne_bytes([h[i], h[i + 1]]) as usize;
    let cut = match h[1] & 0x7f {
        0 => Cut::Whole,
        1 | 4 => Cut::Tcp(at(4)),
        5 => Cut::Udp(at(4)),
        _ => return None,
    };
    if cut == Cut::Whole && h[0] & 1 != 0 {
        // 校验和字段里已有伪首部的和，把后面全部加起来就是结果。
        let q = p.get_mut(at(6)..)?;
        let c = finish(sum(q));
        q.get_mut(at(8)..at(8) + 2)?.copy_from_slice(&c);
    }
    Some((cut, p))
}

/// 把一个包变成一串源符号，校验和全部填好。eth 表示 p 以以太头开头，limit 是包（含以太头）的上限。
///
/// TCP 按 limit 重新切分；其他包不能重切，仍可能超过 limit。放不进 `Buf` 的包丢弃。
pub fn split(p: &mut [u8], eth: bool, cut: Cut, limit: usize, mut out: impl FnMut(Buf)) {
    let limit = limit.min(MAX);
    let head = Head::parse(p, eth);
    let whole = cut == Cut::Whole;
    let room = |h: &Head| limit.saturating_sub(h.end);
    let (h, size) = match (cut, head) {
        // 本来就是单个包、却超过上限的 TCP 数据段，也按大包切开。先核对校验和，免得把坏数据改成好的。
        (Cut::Whole, Some(h)) if p.len() > limit && h.proto == TCP && p.len() > h.end && p[h.l4 + 13] & (SYN | RST | URG) == 0 => {
            if !h.valid(p, sum(&p[h.end..])) {
                return;
            }
            (h, room(&h))
        }
        (Cut::Tcp(n), Some(h)) if h.proto == TCP => (h, n.min(room(&h))),
        (Cut::Udp(n), Some(h)) if h.proto == UDP && h.end + n <= MAX => (h, n),
        _ => {
            if whole && p.len() <= MAX {
                let mut b = Buf::default();
                b.datagram(8 + p.len())[8..].copy_from_slice(p);
                out(b.into_symbol(p.len()));
            }
            return;
        }
    };
    if size == 0 {
        return;
    }
    let tcp = h.proto == TCP;
    let (head, data) = p.split_at_mut(h.end);
    let last = data.len().div_ceil(size).saturating_sub(1);
    let id = if h.v6 { 0 } else { be16(head, h.l3 + 4) };
    let (seq, flags) = if tcp { (be32(head, h.l4 + 4), head[h.l4 + 13]) } else { (0, 0) };
    for (i, d) in data.chunks(size).enumerate() {
        warm(2);
        let n = h.end + d.len();
        let mut b = Buf::default();
        let q = &mut b.datagram(8 + n)[8..];
        let (qh, qd) = q.split_at_mut(h.end);
        qh.copy_from_slice(head);
        let s = copy_sum(qd, d);
        if !h.v6 {
            put16(q, h.l3 + 4, id + i);
        }
        let at = if tcp {
            q[h.l4 + 4..h.l4 + 8].copy_from_slice(&seq.wrapping_add((i * size) as u32).to_be_bytes());
            // CWR 只属于第一段，FIN 和 PSH 只属于最后一段。
            q[h.l4 + 13] = flags & !(if i > 0 { CWR } else { 0 } | if i < last { FIN | PSH } else { 0 });
            h.l4 + 16
        } else {
            put16(q, h.l4 + 4, n - h.l4);
            h.l4 + 6
        };
        h.set_len(q);
        q[at..at + 2].fill(0);
        let c = finish(s + sum_with(&q[h.l4..h.end]) + h.pseudo(q, n - h.l4));
        q[at..at + 2].copy_from_slice(&c);
        out(b.into_symbol(n));
    }
}

// ---- 写：合并 ----

/// 合并中的一个大包。
struct Slot {
    buf: Box<[u8]>,
    len: usize,
    h: Head,
    mss: usize,
    /// 下一段应有的序号。
    next: u32,
    /// 还能不能接着合并：遇到短的一段或 PSH 就到此为止。
    more: bool,
}
/// 以太头（含两层 VLAN）、IPv6 头，加上最长的负载。
const ROOM: usize = 22 + 40 + 65535;

impl Slot {
    /// 接上 p 的负载。校验和不对时什么都不改，返回 false。
    fn add(&mut self, p: &[u8], h: &Head) -> bool {
        let to = &mut self.buf[self.len..self.len + p.len() - h.end];
        if !h.valid(p, copy_sum(to, &p[h.end..])) {
            return false;
        }
        let (n, psh) = (to.len(), p[h.l4 + 13] & PSH);
        self.len += n;
        self.next = be32(p, h.l4 + 4).wrapping_add(n as u32);
        self.more = n == self.mss && psh == 0;
        self.buf[h.l4 + 13] |= psh;
        true
    }
    /// 是否同一条流（同方向）。
    fn same(&self, p: &[u8], h: &Head) -> bool {
        let addr = |h: &Head| if h.v6 { h.l3 + 8..h.l3 + 40 } else { h.l3 + 12..h.l3 + 20 };
        self.h.v6 == h.v6 && self.buf[self.h.l4..self.h.l4 + 4] == p[h.l4..h.l4 + 4] && self.buf[addr(&self.h)] == p[addr(h)]
    }
    /// 除了长度、标识、校验和、序号和 PSH，头部是否都相同；已知是同一条流。
    fn fits(&self, p: &[u8], h: &Head) -> bool {
        let (q, n, t) = (&self.buf, p.len() - h.end, h.l4);
        let ip = if h.v6 { [0..h.l3 + 4, h.l3 + 6..h.l3 + 8] } else { [0..h.l3 + 2, h.l3 + 6..h.l3 + 10] };
        self.more
            && self.h == *h
            && be32(p, t + 4) == self.next
            && n <= self.mss
            && self.len + n <= h.l3 + 65535
            && ip.into_iter().all(|r| q[r.clone()] == p[r])
            && (h.v6 || q[h.l3 + 20..t] == p[h.l3 + 20..t])
            && q[t + 8..t + 13] == p[t + 8..t + 13]
            && (q[t + 13] ^ p[t + 13]) & !PSH == 0
            && q[t + 14..t + 16] == p[t + 14..t + 16]
            && q[t + 18..h.end] == p[t + 18..h.end]
    }
}

/// 写回时的合并器：同时合并最多 [`SLOTS`] 条流，同一条流内保持原有的先后。
///
/// 每写出一个包就调用一次 `out(virtio 头, 包)`。不能合并的包、校验和不对的包原样写出，由内核处理。
pub struct Merge {
    /// 前 open 个正在使用，早的在前。
    slots: Vec<Slot>,
    open: usize,
    eth: bool,
}
const RAW: [u8; VNET] = [0; VNET];

impl Merge {
    pub fn new(eth: bool) -> Merge {
        // 全零的大块内存在第一次写入之前不占用物理内存。
        let slot = |_| Slot { buf: vec![0; ROOM].into(), len: 0, h: Head::default(), mss: 0, next: 0, more: false };
        Merge { slots: (0..SLOTS).map(slot).collect(), open: 0, eth }
    }
    pub fn push(&mut self, p: &[u8], mut out: impl FnMut(&[u8; VNET], &[u8])) {
        let Some(h) = Head::parse(p, self.eth) else {
            // 可能是某条流的分片，先把攒着的都写出去，保持先后。
            self.flush(&mut out);
            return out(&RAW, p);
        };
        if h.proto != TCP {
            return out(&RAW, p);
        }
        let (q, flags) = (&p[h.l3..], p[h.l4 + 13]);
        // 合并会重算 IP 头，所以长度和 IP 头校验和不对的包也不能参加。
        let good = if h.v6 { h.l4 == h.l3 + 40 && be16(q, 4) + 40 == q.len() } else { be16(q, 2) == q.len() && fold(sum_with(&p[h.l3..h.l4])) == 0xffff };
        let plain = good && p.len() > h.end && flags & !(PSH | ECE) == ACK;
        if let Some(i) = self.slots[..self.open].iter().position(|s| s.same(p, &h)) {
            if plain && self.slots[i].fits(p, &h) && self.slots[i].add(p, &h) {
                return;
            }
            self.emit(i, &mut out);
        }
        if !plain || flags & PSH != 0 {
            return out(&RAW, p);
        }
        if self.open == SLOTS {
            self.emit(0, &mut out);
        }
        let s = &mut self.slots[self.open];
        s.buf[..h.end].copy_from_slice(&p[..h.end]);
        (s.len, s.h, s.mss) = (h.end, h, p.len() - h.end);
        if s.add(p, &h) {
            self.open += 1;
        } else {
            out(&RAW, p);
        }
    }
    pub fn flush(&mut self, mut out: impl FnMut(&[u8; VNET], &[u8])) {
        while self.open > 0 {
            self.emit(0, &mut out);
        }
    }
    fn emit(&mut self, i: usize, out: &mut impl FnMut(&[u8; VNET], &[u8])) {
        let s = &mut self.slots[i];
        let (h, p) = (s.h, &mut s.buf[..s.len]);
        let mut v = RAW;
        let mut set = |i: usize, x: usize| v[i..i + 2].copy_from_slice(&(x as u16).to_ne_bytes());
        // 每一段都核对过，因此按“校验和待填”交给内核，不必再算一遍负载。
        set(6, h.l4);
        set(8, 16);
        if p.len() - h.end > s.mss {
            set(2, h.end);
            set(4, s.mss);
            v[1] = if h.v6 { 4 } else { 1 };
        }
        v[0] = 1;
        h.set_len(p);
        let c = fold(h.pseudo(p, p.len() - h.l4)).to_ne_bytes();
        p[h.l4 + 16..h.l4 + 18].copy_from_slice(&c);
        out(&v, p);
        self.slots[i..self.open].rotate_left(1);
        self.open -= 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wwg_base::Rng;

    /// 按定义逐个 16 位相加，用来对照。
    fn naive(b: &[u8]) -> u16 {
        let mut s = 0u32;
        for c in b.chunks(2) {
            s += (c[0] as u32) << 8 | *c.get(1).unwrap_or(&0) as u32;
            s = (s & 0xffff) + (s >> 16);
        }
        s as u16
    }
    fn fill(r: &mut Rng, b: &mut [u8]) {
        b.iter_mut().for_each(|x| *x = r.next() as u8);
    }
    fn bytes(r: &mut Rng, n: usize) -> Vec<u8> {
        let mut v = vec![0; n];
        fill(r, &mut v);
        v
    }

    #[test]
    fn sums_match_definition() {
        let mut r = Rng(1);
        for i in 0..4000 {
            let n = if i % 50 == 0 { r.below(66_000) } else { r.below(300) } as usize;
            let at = r.below(9) as usize;
            let mut v = bytes(&mut r, at + n);
            match i % 5 {
                0 => v.fill(0xff), // 进位最多
                1 => v.fill(0),
                _ => {}
            }
            let b = &v[at..];
            let want = naive(b).to_be_bytes();
            let mut to = vec![7u8; n + 2];
            assert_eq!(fold(sum(b)).to_ne_bytes(), want);
            assert_eq!(fold(sum_with(b)).to_ne_bytes(), want);
            assert_eq!(fold(copy_sum(&mut to[1..n + 1], b)).to_ne_bytes(), want);
            assert!(to[1..n + 1] == *b && to[0] == 7 && to[n + 1] == 7);
        }
        assert_eq!(fold(u64::MAX), 0xffff);
        assert_eq!(fold(0x1_0000_ffff), 1);
        assert_eq!(finish(0xffff), [0xff; 2]);
    }

    /// 测试用包的写法；与被测代码各写各的，才能互相核对。
    #[derive(Clone, Copy, Debug)]
    struct Spec {
        l2: usize,
        v6: bool,
        ip_opt: usize, // IPv4 选项或 IPv6 扩展头的长度
        tcp_opt: usize,
        udp: bool,
        flow: u8,
        seq: u32,
        flags: u8,
        window: u16,
        id: u16,
    }
    const PLAIN: Spec = Spec { l2: 0, v6: false, ip_opt: 0, tcp_opt: 12, udp: false, flow: 1, seq: 1000, flags: ACK, window: 500, id: 9 };
    impl Spec {
        fn random(r: &mut Rng) -> Spec {
            let v6 = r.below(2) == 1;
            Spec {
                l2: [0, 14, 18][r.below(3) as usize],
                v6,
                ip_opt: [0, 0, 8, if v6 { 24 } else { 40 }][r.below(4) as usize],
                tcp_opt: [0, 12, 40][r.below(3) as usize],
                udp: r.below(4) == 0,
                flow: r.next() as u8,
                seq: r.next() as u32,
                flags: ACK | [0, PSH, FIN | PSH, CWR | ECE, ECE][r.below(5) as usize],
                window: r.next() as u16,
                id: r.next() as u16,
            }
        }
        fn l3(&self) -> (usize, usize) {
            (self.l2, self.l2 + if self.v6 { 40 } else { 20 } + self.ip_opt)
        }
        fn head(&self) -> usize {
            self.l3().1 + if self.udp { 8 } else { 20 + self.tcp_opt }
        }
        /// 完整的包，校验和正确。
        fn build(&self, data: &[u8]) -> Vec<u8> {
            let mut p = vec![];
            let kind: [u8; 2] = if self.v6 { [0x86, 0xdd] } else { [8, 0] };
            match self.l2 {
                0 => {}
                14 => p.extend([&[2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2][..], &kind].concat()),
                _ => p.extend([&[2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 0x81, 0, 0, 5][..], &kind].concat()),
            }
            let (l3, l4) = self.l3();
            let proto = if self.udp { 17 } else { 6 };
            let len = self.head() - l3 + data.len();
            if self.v6 {
                p.extend([0x60, 1, 2, 3]);
                p.extend(((len - 40) as u16).to_be_bytes());
                p.extend([if self.ip_opt > 0 { 60 } else { proto }, 64]);
                p.extend([0xfd; 15].iter().chain(&[self.flow]).chain(&[0xfd; 15]).chain(&[0]));
                if self.ip_opt > 0 {
                    p.extend([proto, (self.ip_opt / 8 - 1) as u8, 1, (self.ip_opt - 4) as u8]);
                    p.resize(l4, 0);
                }
            } else {
                p.extend([0x40 | (5 + self.ip_opt / 4) as u8, 0]);
                p.extend((len as u16).to_be_bytes());
                p.extend(self.id.to_be_bytes());
                p.extend([0x40, 0, 64, proto, 0, 0, 10, 0, 0, self.flow, 10, 0, 1, 1]);
                p.resize(l4, 1);
                let c = !naive(&p[l3..l4]);
                p[l3 + 10..l3 + 12].copy_from_slice(&c.to_be_bytes());
            }
            p.extend([0x10, self.flow, 0x20, 1]);
            if self.udp {
                p.extend(((8 + data.len()) as u16).to_be_bytes());
                p.extend([0, 0]);
            } else {
                p.extend(self.seq.to_be_bytes());
                p.extend([9, 9, 9, 9, (5 + self.tcp_opt / 4) as u8 * 16, self.flags]);
                p.extend(self.window.to_be_bytes());
                p.extend([0, 0, 0, 0]);
                p.resize(p.len() + self.tcp_opt, 1);
            }
            p.extend(data);
            let c = match !self.l4_sum(&p) {
                0 => 0xffff,
                c => c,
            };
            let at = l4 + if self.udp { 6 } else { 16 };
            p[at..at + 2].copy_from_slice(&c.to_be_bytes());
            p
        }
        /// 传输层连同伪首部的和；包正确时为 0xffff。
        fn l4_sum(&self, p: &[u8]) -> u16 {
            let (l3, l4) = self.l3();
            let addr = if self.v6 { &p[l3 + 8..l3 + 40] } else { &p[l3 + 12..l3 + 20] };
            let len = ((p.len() - l4) as u32).to_be_bytes();
            naive(&[addr, &len, &[0, if self.udp { 17 } else { 6 }], &p[l4..]].concat())
        }
        /// 内核交来的大包：校验和字段只有伪首部的和。
        fn big(&self, mss: usize, data: &[u8]) -> Vec<u8> {
            let mut p = self.build(data);
            let (l3, l4) = self.l3();
            let addr = if self.v6 { l3 + 8..l3 + 40 } else { l3 + 12..l3 + 20 };
            let len = ((p.len() - l4) as u32).to_be_bytes();
            let c = naive(&[&p[addr], &len, &[0, if self.udp { 17 } else { 6 }]].concat());
            let off = if self.udp { 6 } else { 16 };
            p[l4 + off..l4 + off + 2].copy_from_slice(&c.to_be_bytes());
            let kind = if self.udp { 5 } else { 1 + 3 * self.v6 as u8 } | if self.flags & CWR != 0 { 0x80 } else { 0 };
            [&header(kind, self.head(), mss, l4, off)[..], &p].concat()
        }
        /// 第 i 段应有的样子。
        fn segment(&self, i: usize, size: usize, data: &[u8]) -> Vec<u8> {
            let (first, last) = (i == 0, (i + 1) * size >= data.len());
            let flags = self.flags & !(if first { 0 } else { CWR } | if last { 0 } else { FIN | PSH });
            let s = Spec { id: self.id.wrapping_add(i as u16), seq: self.seq.wrapping_add((i * size) as u32), flags, ..*self };
            s.build(&data[i * size..data.len().min((i + 1) * size)])
        }
    }
    fn header(kind: u8, hl: usize, size: usize, start: usize, off: usize) -> [u8; VNET] {
        let mut h = [0; VNET];
        (h[0], h[1]) = (1, kind);
        for (i, v) in [hl, size, start, off].into_iter().enumerate() {
            h[2 + 2 * i..4 + 2 * i].copy_from_slice(&(v as u16).to_ne_bytes());
        }
        h
    }
    fn cut(raw: &[u8], eth: bool, limit: usize) -> Vec<Vec<u8>> {
        let mut raw = raw.to_vec();
        let mut v = vec![];
        if let Some((c, p)) = open(&mut raw) {
            split(p, eth, c, limit, |b| {
                assert_eq!(u16::from_be_bytes([b[0], b[1]]) as usize, b.len() - 2);
                v.push(b[2..].to_vec());
            });
        }
        v
    }

    #[test]
    fn split_matches_definition() {
        let mut r = Rng(2);
        for _ in 0..600 {
            let s = Spec::random(&mut r);
            let mss = 200 + r.below(1200) as usize;
            let n = 1 + r.below(if s.udp { 20_000 } else { 64_000 }) as usize;
            let data = bytes(&mut r, n);
            // 上限有时比网卡 MTU 小，这时 TCP 用更小的段；UDP 不能重切。
            let limit = s.head() + if r.below(2) == 0 { mss + 50 } else { mss - 100 };
            let size = if s.udp { mss } else { mss.min(limit - s.head()) };
            let got = cut(&s.big(mss, &data), s.l2 > 0, limit);
            assert_eq!(got.len(), n.div_ceil(size), "{s:?}");
            for (i, g) in got.iter().enumerate() {
                assert!(*g == s.segment(i, size, &data), "{s:?} 第 {i} 段");
                assert_eq!(s.l4_sum(g), 0xffff);
            }
        }
    }

    #[test]
    fn whole_packets() {
        let mut r = Rng(3);
        for _ in 0..500 {
            let s = Spec::random(&mut r);
            let n = r.below(1300) as usize;
            let data = bytes(&mut r, n);
            let want = s.build(&data);
            // 校验和待填的普通包。
            let mut raw = s.big(0, &data);
            raw[1] = 0;
            assert!(cut(&raw, s.l2 > 0, 1500) == std::slice::from_ref(&want), "{s:?}");
            // 校验和已经完整的包原样通过，哪怕是错的。
            let mut odd = [&RAW[..], &want].concat();
            *odd.last_mut().unwrap() ^= 1;
            assert_eq!(cut(&odd, s.l2 > 0, 1500), [odd[VNET..].to_vec()]);
        }
        // 超过上限的单个包：TCP 重新切分，UDP 原样交出，坏的 TCP 包不能因此变成好的。
        let data = bytes(&mut r, 1380);
        let tcp = [&RAW[..], &PLAIN.build(&data)].concat();
        let got = cut(&tcp, false, 1000);
        assert_eq!(got, [PLAIN.segment(0, 948, &data), PLAIN.segment(1, 948, &data)]);
        let mut bad = tcp.clone();
        bad[700] ^= 4;
        assert!(cut(&bad, false, 1000).is_empty());
        let udp = [&RAW[..], &Spec { udp: true, ..PLAIN }.build(&data)].concat();
        assert_eq!(cut(&udp, false, 1000), [udp[VNET..].to_vec()]);
        let syn = [&RAW[..], &Spec { flags: SYN, ..PLAIN }.build(&data)].concat();
        assert_eq!(cut(&syn, false, 1000), [syn[VNET..].to_vec()]);
        // 放不进 Buf、没有负载空间、长度为零的段。
        assert!(cut(&[&RAW[..], &Spec { udp: true, ..PLAIN }.build(&[0; 1600])].concat(), false, 9000).is_empty());
        assert_eq!(cut(&PLAIN.big(9000, &[1; 9000]), false, 9000)[0].len(), MAX);
        assert!(cut(&PLAIN.big(1000, &data), false, 52).is_empty());
        assert!(cut(&PLAIN.big(0, &data), false, 1420).is_empty());
        assert!(cut(&Spec { udp: true, ..PLAIN }.big(1507, &[0; 4000]), false, 1420).is_empty());
    }

    /// 写出的一个包展开成各段；IP ID 不比较，统一清零。
    fn expand(h: &[u8; VNET], p: &[u8], eth: bool) -> Vec<Vec<u8>> {
        cut(&[&h[..], p].concat(), eth, MAX).into_iter().map(|p| no_id(p, eth)).collect()
    }
    fn no_id(mut p: Vec<u8>, eth: bool) -> Vec<u8> {
        if let Some(h) = Head::parse(&p, eth).filter(|h| !h.v6) {
            p[h.l3 + 4..h.l3 + 6].fill(0);
            p[h.l3 + 10..h.l3 + 12].fill(0);
        }
        p
    }

    #[test]
    fn merge_restores_big_packet() {
        let mut r = Rng(4);
        for i in 0..300 {
            let flags = ACK | [0, PSH, ECE][i % 3];
            let s = Spec { udp: false, flags, ip_opt: if i % 2 == 0 { 0 } else { 8 }, ..Spec::random(&mut r) };
            let s = Spec { ip_opt: if s.v6 { 0 } else { s.ip_opt }, ..s };
            let (mss, n) = (500 + r.below(900) as usize, 3000 + r.below(62_000) as usize);
            let data = bytes(&mut r, n);
            let big = s.big(mss, &data);
            let mut m = Merge::new(s.l2 > 0);
            let mut got = vec![];
            for p in cut(&big, s.l2 > 0, 1600) {
                m.push(&p, |h, p| got.push([&h[..], p].concat()));
            }
            assert!(got.is_empty());
            m.flush(|h, p| got.push([&h[..], p].concat()));
            // 与内核给出的大包逐字节相同，包括部分校验和与 virtio 头。
            assert!(got == [big], "{s:?}");
        }
    }

    #[test]
    fn merge_keeps_order_and_content() {
        let mut r = Rng(5);
        for round in 0..60 {
            let (eth, flows) = (round % 2 == 1, 1 + r.below(14) as usize);
            let mut m = Merge::new(eth);
            let mut state: Vec<Spec> =
                (0..flows).map(|i| Spec { flow: i as u8, v6: i % 2 == 1, l2: 14 * eth as usize, seq: r.next() as u32, ..PLAIN }).collect();
            let (mut sent, mut got) = (vec![vec![]; 256], vec![vec![]; 256]);
            let mut writes = 0;
            // 按来源地址的最后一个字节分流；坏包改的是负载，不影响分流。
            let key = |p: &[u8]| {
                let l3 = 14 * eth as usize;
                p[l3 + if p[l3] >> 4 == 6 { 23 } else { 15 }] as usize
            };
            let mut push = |m: &mut Merge, p: Option<&[u8]>| {
                let mut out = |h: &[u8; VNET], p: &[u8]| {
                    writes += 1;
                    expand(h, p, eth).into_iter().for_each(|p| got[key(&p)].push(p));
                };
                match p {
                    Some(p) => m.push(p, &mut out),
                    None => m.flush(&mut out),
                }
            };
            let mut segments = 0;
            for _ in 0..1500 {
                let i = r.below(flows as u64) as usize;
                let run = 1 + r.below(6);
                for _ in 0..run {
                    let s = &mut state[i];
                    let odd = r.below(100);
                    let mut now = Spec { udp: odd == 0, ..*s };
                    let mut n = 1000;
                    match odd {
                        1 => n = 0,                          // 纯 ACK
                        2 => n = 1 + r.below(1200) as usize, // 长短不一
                        3 => now.flags |= PSH,
                        4 => now.flags |= [FIN, RST, SYN, URG, CWR][r.below(5) as usize],
                        5 => now.flags |= ECE,
                        6 => now.window ^= 1,
                        7 => now.seq = now.seq.wrapping_sub(500),  // 重传
                        8 => now.seq = now.seq.wrapping_add(1000), // 有空洞
                        9 => now.tcp_opt = 0,
                        10 => now.ip_opt = 8,
                        _ => {}
                    }
                    let mut p = now.build(&bytes(&mut r, n));
                    if odd == 11 {
                        *p.last_mut().unwrap() ^= 1; // 坏包
                    }
                    if !now.udp && odd != 11 {
                        s.seq = now.seq.wrapping_add(n as u32);
                    }
                    push(&mut m, Some(&p));
                    sent[i].push(no_id(p, eth));
                    segments += 1;
                }
            }
            push(&mut m, None);
            // UDP 不参与排队，可以赶在同一地址的 TCP 之前；两类分开比较。
            let part =
                |v: &[Vec<u8>], udp: bool| -> Vec<Vec<u8>> { v.iter().filter(|p| (Head::parse(p, eth).unwrap().proto == UDP) == udp).cloned().collect() };
            for i in 0..flows {
                assert!(part(&sent[i], false) == part(&got[i], false) && part(&sent[i], true) == part(&got[i], true), "第 {round} 轮，流 {i}");
            }
            // 流不多时，交错到达也要能合并。
            if flows <= SLOTS {
                assert!(writes * 3 < segments, "{flows} 条流：{segments} 段写了 {writes} 次");
            }
        }
    }

    #[test]
    fn merge_rejects() {
        let collect = |ps: &[Vec<u8>]| {
            let (mut m, mut v) = (Merge::new(false), vec![]);
            ps.iter().for_each(|p| m.push(p, |h, p| v.push((*h, p.to_vec()))));
            m.flush(|h, p| v.push((*h, p.to_vec())));
            v
        };
        for v6 in [false, true] {
            let s = Spec { v6, ..PLAIN };
            let (a, b) = (s.build(&[1; 1000]), Spec { seq: 2000, ..s }.build(&[2; 1000]));
            assert_eq!(collect(&[a.clone(), b.clone()]).len(), 1);
            // 第二段任何一个字节出错，都不能并进第一段：要么原样写出，要么自成一包且校验和仍然对不上。
            for at in 0..b.len() {
                let mut x = b.clone();
                x[at] ^= 0x10;
                let v = collect(&[a.clone(), x.clone()]);
                assert_eq!(v.len(), 2, "字节 {at}");
                let hit = v.iter().any(|(h, p)| *h == RAW && *p == x);
                // IPv6 流标签、业务类别和跳数，IPv4 的 TTL 等不受传输层校验和保护，改了只是另一个合法的包。
                assert!(hit || v6 && matches!(at, 0..4 | 7), "字节 {at}");
            }
        }
        // IPv4 选项不同、其余都正确的包。
        let s = Spec { ip_opt: 8, ..PLAIN };
        let (a, mut b) = (s.build(&[1; 1000]), Spec { seq: 2000, ..s }.build(&[2; 1000]));
        assert_eq!(collect(&[a.clone(), b.clone()]).len(), 1);
        b[20] = 0;
        b[10..12].fill(0);
        let c = !naive(&b[..28]);
        b[10..12].copy_from_slice(&c.to_be_bytes());
        assert_eq!(collect(&[a, b]).len(), 2);
        // 总长不超过 IP 包的上限。
        let v = collect(&(0..100).map(|i| Spec { seq: 1000 + 1000 * i, ..PLAIN }.build(&[3; 1000])).collect::<Vec<_>>());
        assert_eq!(v.iter().map(|(_, p)| p.len()).collect::<Vec<_>>(), [52 + 65_000, 52 + 35_000]);
        // IPv6 单个包可以达到 65575 字节。
        let max = Spec { v6: true, tcp_opt: 0, ..PLAIN }.build(&vec![7; 65535 - 20]);
        assert_eq!(collect(std::slice::from_ref(&max)).len(), 1);
    }

    /// 分片看不到端口，只能先写出攒着的，才不会赶到同一条流的前面。
    #[test]
    fn fragments_keep_order() {
        for v6 in [false, true] {
            let s = Spec { v6, ..PLAIN };
            let mut f = Spec { seq: 2000, ..s }.build(&[2; 1000]);
            if v6 {
                f[6] = 44;
                f.splice(40..40, [6, 0, 0, 1, 0, 0, 0, 9]);
                let n = f.len() as u16 - 40;
                f[4..6].copy_from_slice(&n.to_be_bytes());
            } else {
                f[6] = 0x20;
                f[10..12].fill(0);
                let c = !naive(&f[..20]);
                f[10..12].copy_from_slice(&c.to_be_bytes());
            }
            let (mut m, mut v) = (Merge::new(false), vec![]);
            for p in [&s.build(&[1; 1000]), &f] {
                m.push(p, |_, p| v.push(p.to_vec()));
            }
            assert!(v.len() == 2 && v[1] == f, "v6={v6}");
        }
    }

    #[test]
    fn garbage() {
        let mut r = Rng(6);
        let mut merges = [Merge::new(false), Merge::new(true)];
        for i in 0..200_000 {
            let mut v = if i % 4 == 0 {
                let n = r.below(120) as usize;
                bytes(&mut r, n)
            } else {
                // 由正确的包改几个字节、截断而来，能走到更深的地方。
                let s = Spec::random(&mut r);
                let n = r.below(300) as usize;
                let mut v = s.big(r.below(200) as usize, &vec![0; n]);
                for _ in 0..r.below(4) {
                    let at = r.below(v.len().min(90) as u64) as usize;
                    v[at] = r.next() as u8;
                }
                v.truncate(r.below(2 * v.len() as u64 + 1) as usize);
                v
            };
            let eth = r.below(2) == 1;
            let limit = [0, 60, 576, 1420, usize::MAX][r.below(5) as usize];
            let mut total = 0;
            if let Some((c, p)) = open(&mut v) {
                split(p, eth, c, limit, |b| total += b.len());
            }
            assert!(total <= 300 * 200);
            let p = v.get(VNET..).unwrap_or(&v);
            let m = &mut merges[eth as usize];
            m.push(p, |_, p| assert!(p.len() < 66_000));
            if i % 50 == 0 {
                m.flush(|_, _| {});
            }
        }
    }
}
