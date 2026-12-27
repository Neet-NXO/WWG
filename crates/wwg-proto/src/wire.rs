//! 内层帧的首字节，以及上层控制帧的编码与解码。整数一律大端。
use std::net::{IpAddr, SocketAddr};
use wwg_base::{Buf, random_below};

// 内层帧首字节。IPv4、IPv6 包的首个半字节本来就是 4 和 6，不另占字节。
/// 纯填充。
pub const PADDING: u8 = 0x00;
/// 完整以太帧。
pub const ETHERNET: u8 = 0x10;
/// 压缩以太帧，后接上下文号。
pub const COMPRESSED: u8 = 0x20;
/// 修复包，只看高 4 位。
pub const REPAIR: u8 = 0x30;
/// 测试负载。
pub const LOAD: u8 = 0x90;
/// 重传。
pub const RESEND: u8 = 0xA0;

// 控制帧首字节。前三个由传输引擎自己编解码。
pub const FEEDBACK: u8 = 0x50;
pub const NACK: u8 = 0x51;
pub const POLICY: u8 = 0x52;
pub const PING: u8 = 0x53;
pub const PONG: u8 = 0x54;
pub const STREAM: u8 = 0x55;
pub const STREAM_ACK: u8 = 0x56;
pub const PATHS: u8 = 0x57;
/// 以太头上下文的建立与确认，见 `l2`。
pub const CONTEXT: u8 = 0x58;
pub const CLOSE: u8 = 0x59;
pub const STATS_REQ: u8 = 0x5A;
pub const STATS: u8 = 0x5B;
pub const TEST: u8 = 0x5C;
pub const RELAY: u8 = 0x5D;
/// 试探承载还通不通，也由传输引擎处理。
pub const PROBE: u8 = 0x5E;

/// PING 标志：这是路径 MTU 探测。
pub const PING_PMTU: u8 = 1;
/// PING 除附带内容外的长度。
pub const PING_LEN: usize = 12;
/// STREAM 除数据外的长度。
pub const STREAM_LEN: usize = 11;

/// 一个 STREAM_ACK 最多报告的区间数。
pub const ACK_RANGES: usize = 64;

/// `Buf` 从空的开始最多能写入的字节数。
pub(crate) const ROOM: usize = Buf::RX_LEN - 6;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum RelayOp {
    /// 请求开通到某节点的电路。
    Request = 1,
    /// 已开通。
    Opened = 2,
    /// 对方向你开通。
    Incoming = 3,
    Close = 4,
    Refused = 5,
}

/// 上层处理的控制帧。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Control<'a> {
    /// extra 是附带的零字节个数，用来凑到需要的长度。
    Ping {
        token: u64,
        flags: u8,
        extra: u16,
    },
    /// spent：处理用时，微秒。outer：收到的外层长度。from 为 None 时（地址族 0）后面没有地址和端口。
    Pong {
        token: u64,
        spent: u32,
        outer: u16,
        from: Option<SocketAddr>,
    },
    Stream {
        offset: u64,
        data: &'a [u8],
    },
    /// 已连续收到 next 之前的全部字节，还可以接收 window 字节。
    /// held 是其后已经收到的区间，每个为（起点减 next u32，长度 u32），从前往后排列；发送端据此只补缺的部分。
    /// 它写在帧尾：`区间个数 u8 | 区间…`。没有这一部分，或后面全是零填充时，为空。
    StreamAck {
        next: u64,
        window: u32,
        held: &'a [[u8; 8]],
    },
    Paths {
        flags: u8,
        want: u16,
        ends: Vec<SocketAddr>,
    },
    /// head 是 14 或 18 字节的以太头。confirm 为真时是对方的确认，内容与建立时完全相同。
    Context {
        confirm: bool,
        id: u8,
        head: &'a [u8],
    },
    Close {
        reason: u8,
    },
    StatsReq {
        token: u32,
    },
    Stats {
        token: u32,
        json: &'a [u8],
    },
    /// dir：方向，含义由上层约定。secs：时长。kbps：速率上限。
    Test {
        start: bool,
        dir: u8,
        secs: u16,
        kbps: u32,
    },
    Relay {
        op: RelayOp,
        circuit: u32,
        node: [u8; 32],
    },
}

/// 逐项读取，长度不够时返回 None。
struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (a, b) = self.0.split_at_checked(n)?;
        self.0 = b;
        Some(a)
    }
    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.array::<1>()?[0])
    }
    fn u16(&mut self) -> Option<u16> {
        self.array().map(u16::from_be_bytes)
    }
    fn u32(&mut self) -> Option<u32> {
        self.array().map(u32::from_be_bytes)
    }
    fn u64(&mut self) -> Option<u64> {
        self.array().map(u64::from_be_bytes)
    }
    fn end(&mut self, family: u8) -> Option<SocketAddr> {
        let ip: IpAddr = match family {
            4 => self.array::<4>()?.into(),
            6 => self.array::<16>()?.into(),
            _ => return None,
        };
        Some(SocketAddr::new(ip.to_canonical(), self.u16()?))
    }
}

/// 端点：族 u8（4 或 6）、地址、端口。双栈套接字给出的 ::ffff:a.b.c.d 按 IPv4 写。
pub fn put_end(b: &mut Buf, a: SocketAddr) {
    match a.ip().to_canonical() {
        IpAddr::V4(x) => {
            b.extend_from_slice(&[4]);
            b.extend_from_slice(&x.octets());
        }
        IpAddr::V6(x) => {
            b.extend_from_slice(&[6]);
            b.extend_from_slice(&x.octets());
        }
    }
    b.extend_from_slice(&a.port().to_be_bytes());
}
/// 读一个端点，返回它和占用的字节数。
pub fn get_end(b: &[u8]) -> Option<(SocketAddr, usize)> {
    let mut r = Reader(b);
    let family = r.u8()?;
    Some((r.end(family)?, b.len() - r.0.len()))
}

impl<'a> Control<'a> {
    /// 后面的填充被忽略。未知的类型、由传输引擎处理的类型和不完整的帧返回 None。
    pub fn decode(b: &'a [u8]) -> Option<Control<'a>> {
        let mut r = Reader(b);
        Some(match r.u8()? {
            PING => {
                let (token, flags, extra) = (r.u64()?, r.u8()?, r.u16()?);
                r.take(extra as usize)?;
                Control::Ping { token, flags, extra }
            }
            PONG => {
                let (token, spent, outer) = (r.u64()?, r.u32()?, r.u16()?);
                let from = match r.u8()? {
                    0 => None,
                    family => Some(r.end(family)?),
                };
                Control::Pong { token, spent, outer, from }
            }
            STREAM => {
                let (offset, n) = (r.u64()?, r.u16()?);
                Control::Stream { offset, data: r.take(n as usize)? }
            }
            STREAM_ACK => {
                let (next, window) = (r.u64()?, r.u32()?);
                let n = r.u8().unwrap_or(0) as usize;
                let held = if n <= ACK_RANGES { r.take(8 * n).unwrap_or(&[]) } else { &[] };
                Control::StreamAck { next, window, held: held.as_chunks().0 }
            }
            PATHS => {
                let (flags, want, n) = (r.u8()?, r.u16()?, r.u8()?);
                let mut ends = vec![];
                for _ in 0..n {
                    let family = r.u8()?;
                    ends.push(r.end(family)?);
                }
                Control::Paths { flags, want, ends }
            }
            CONTEXT => {
                let (op, id, n) = (r.u8()?, r.u8()?, r.u8()?);
                if !matches!(op, 1 | 2) || !matches!(n, 14 | 18) {
                    return None;
                }
                Control::Context { confirm: op == 2, id, head: r.take(n as usize)? }
            }
            CLOSE => Control::Close { reason: r.u8()? },
            STATS_REQ => Control::StatsReq { token: r.u32()? },
            STATS => {
                let (token, n) = (r.u32()?, r.u16()?);
                Control::Stats { token, json: r.take(n as usize)? }
            }
            TEST => {
                let start = match r.u8()? {
                    1 => true,
                    2 => false,
                    _ => return None,
                };
                Control::Test { start, dir: r.u8()?, secs: r.u16()?, kbps: r.u32()? }
            }
            RELAY => {
                let op = match r.u8()? {
                    1 => RelayOp::Request,
                    2 => RelayOp::Opened,
                    3 => RelayOp::Incoming,
                    4 => RelayOp::Close,
                    5 => RelayOp::Refused,
                    _ => return None,
                };
                let c = r.array::<3>()?;
                Control::Relay { op, circuit: u32::from_be_bytes([0, c[0], c[1], c[2]]), node: r.array()? }
            }
            _ => return None,
        })
    }

    /// 编码成一帧，不含随机填充。超过一个包缓冲（1,536 字节）时返回 None；是否超过路径的内层上限由调用者检查。
    pub fn encode(&self) -> Option<Buf> {
        let fixed = |head: &[u8]| {
            let mut b = Buf::new();
            b.extend_from_slice(head);
            b
        };
        let mut b;
        match self {
            Control::Ping { token, flags, extra } => {
                if PING_LEN + *extra as usize > ROOM {
                    return None;
                }
                b = fixed(&[PING]);
                b.extend_from_slice(&token.to_be_bytes());
                b.extend_from_slice(&[*flags]);
                b.extend_from_slice(&extra.to_be_bytes());
                b.resize(PING_LEN + *extra as usize);
            }
            Control::Pong { token, spent, outer, from } => {
                b = fixed(&[PONG]);
                b.extend_from_slice(&token.to_be_bytes());
                b.extend_from_slice(&spent.to_be_bytes());
                b.extend_from_slice(&outer.to_be_bytes());
                match from {
                    Some(a) => put_end(&mut b, *a),
                    None => b.extend_from_slice(&[0]),
                }
            }
            Control::Stream { offset, data } => {
                if STREAM_LEN + data.len() > ROOM {
                    return None;
                }
                b = fixed(&[STREAM]);
                b.extend_from_slice(&offset.to_be_bytes());
                b.extend_from_slice(&(data.len() as u16).to_be_bytes());
                b.extend_from_slice(data);
            }
            Control::StreamAck { next, window, held } => {
                if held.len() > ACK_RANGES {
                    return None;
                }
                b = fixed(&[STREAM_ACK]);
                b.extend_from_slice(&next.to_be_bytes());
                b.extend_from_slice(&window.to_be_bytes());
                b.extend_from_slice(&[held.len() as u8]);
                b.extend_from_slice(held.as_flattened());
            }
            Control::Paths { flags, want, ends } => {
                // 一个端点最多 19 字节。
                if ends.len() > (ROOM - 5) / 19 {
                    return None;
                }
                b = fixed(&[PATHS, *flags]);
                b.extend_from_slice(&want.to_be_bytes());
                b.extend_from_slice(&[ends.len() as u8]);
                for a in ends {
                    put_end(&mut b, *a);
                }
            }
            Control::Context { confirm, id, head } => {
                if !matches!(head.len(), 14 | 18) {
                    return None;
                }
                b = fixed(&[CONTEXT, 1 + *confirm as u8, *id, head.len() as u8]);
                b.extend_from_slice(head);
            }
            Control::Close { reason } => b = fixed(&[CLOSE, *reason]),
            Control::StatsReq { token } => {
                b = fixed(&[STATS_REQ]);
                b.extend_from_slice(&token.to_be_bytes());
            }
            Control::Stats { token, json } => {
                if 7 + json.len() > ROOM {
                    return None;
                }
                b = fixed(&[STATS]);
                b.extend_from_slice(&token.to_be_bytes());
                b.extend_from_slice(&(json.len() as u16).to_be_bytes());
                b.extend_from_slice(json);
            }
            Control::Test { start, dir, secs, kbps } => {
                b = fixed(&[TEST, if *start { 1 } else { 2 }, *dir]);
                b.extend_from_slice(&secs.to_be_bytes());
                b.extend_from_slice(&kbps.to_be_bytes());
            }
            Control::Relay { op, circuit, node } => {
                b = fixed(&[RELAY, *op as u8]);
                b.extend_from_slice(&circuit.to_be_bytes()[1..]);
                b.extend_from_slice(node);
            }
        }
        Some(b)
    }
}

/// 给短控制帧加 0 到 40 字节随机长度的填充，使包长不暴露帧的种类；总长不超过 max。
/// 长的帧（数据满载的 STREAM、测 MTU 的 PING）不加。
pub fn pad(b: &mut Buf, max: usize) {
    if b.len() < 256 {
        let n = b.len() + random_below(41) as usize;
        b.resize(n.min(max.max(b.len())));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wwg_base::Rng;

    fn all() -> Vec<Control<'static>> {
        let v4: SocketAddr = "1.2.3.4:5678".parse().unwrap();
        let v6: SocketAddr = "[2001:db8::9]:443".parse().unwrap();
        vec![
            Control::Ping { token: 0x0102_0304_0506_0708, flags: PING_PMTU, extra: 0 },
            Control::Ping { token: 1, flags: 0, extra: 1400 },
            Control::Pong { token: 2, spent: 70_000, outer: 1500, from: Some(v4) },
            Control::Pong { token: 2, spent: 0, outer: 60, from: Some(v6) },
            Control::Pong { token: 2, spent: 0, outer: 60, from: None },
            Control::Stream { offset: 1 << 40, data: b"hello" },
            Control::Stream { offset: 0, data: b"" },
            Control::StreamAck { next: 77, window: 65536, held: &[] },
            Control::Paths { flags: 1, want: 8, ends: vec![v4, v6, v4] },
            Control::Paths { flags: 0, want: 300, ends: vec![] },
            Control::Context { confirm: false, id: 255, head: &[7; 14] },
            Control::Context { confirm: true, id: 0, head: &[9; 18] },
            Control::Close { reason: 3 },
            Control::StatsReq { token: 9 },
            Control::Stats { token: 9, json: b"{\"a\":1}" },
            Control::Test { start: true, dir: 1, secs: 10, kbps: 100_000 },
            Control::Test { start: false, dir: 0, secs: 0, kbps: 0 },
            Control::Relay { op: RelayOp::Request, circuit: 0xABCDEF, node: [5; 32] },
            Control::Relay { op: RelayOp::Refused, circuit: 1, node: [0; 32] },
        ]
    }

    #[test]
    fn round_trip_padding_and_truncation() {
        for c in all() {
            let mut b = c.encode().unwrap();
            assert_eq!(Control::decode(&b).as_ref(), Some(&c));
            for n in 0..b.len() - matches!(c, Control::StreamAck { .. }) as usize {
                assert_eq!(Control::decode(&b[..n]), None, "{c:?} 截到 {n} 字节");
            }
            let n = b.len();
            b.resize(n + 40);
            b[n..].fill(0xEE); // 填充的内容必须被忽略
            assert_eq!(Control::decode(&b), Some(c));
        }
        // 只有 design.md 规定的 13 字节，或后面是零填充：没有区间
        let c = Control::StreamAck { next: 7, window: 8, held: &[[1; 8], [2; 8]] };
        let mut b = c.encode().unwrap();
        assert_eq!(Control::decode(&b), Some(c));
        for n in 0..b.len() {
            let want = (n >= 13).then_some(Control::StreamAck { next: 7, window: 8, held: &[] });
            assert_eq!(Control::decode(&b[..n]), want);
        }
        b[13..].fill(0);
        assert_eq!(Control::decode(&b), Some(Control::StreamAck { next: 7, window: 8, held: &[] }));
    }

    /// 与 design.md 3.4 的字节逐一对照。
    #[test]
    fn exact_bytes() {
        let enc = |c: Control| c.encode().unwrap().to_vec();
        assert_eq!(enc(Control::Ping { token: 1, flags: 1, extra: 2 }), [0x53, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 2, 0, 0]);
        let from = Some("1.2.3.4:258".parse().unwrap());
        assert_eq!(enc(Control::Pong { token: 2, spent: 3, outer: 1500, from }), [0x54, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 3, 5, 0xDC, 4, 1, 2, 3, 4, 1, 2]);
        assert_eq!(enc(Control::Stream { offset: 5, data: &[8, 9] }), [0x55, 0, 0, 0, 0, 0, 0, 0, 5, 0, 2, 8, 9]);
        assert_eq!(
            enc(Control::StreamAck { next: 6, window: 7, held: &[[0, 0, 0, 5, 0, 0, 0, 1]] }),
            [0x56, 0, 0, 0, 0, 0, 0, 0, 6, 0, 0, 0, 7, 1, 0, 0, 0, 5, 0, 0, 0, 1]
        );
        assert_eq!(enc(Control::Paths { flags: 3, want: 4, ends: vec!["9.8.7.6:5".parse().unwrap()] }), [0x57, 3, 0, 4, 1, 4, 9, 8, 7, 6, 0, 5]);
        assert_eq!(enc(Control::Test { start: true, dir: 2, secs: 3, kbps: 4 }), [0x5C, 1, 2, 0, 3, 0, 0, 0, 4]);
        let mut relay = vec![0x5D, 2, 1, 2, 3];
        relay.extend([4; 32]);
        assert_eq!(enc(Control::Relay { op: RelayOp::Opened, circuit: 0x010203, node: [4; 32] }), relay);
        let mut context = vec![0x58, 1, 9, 14];
        context.extend([6; 14]);
        assert_eq!(enc(Control::Context { confirm: false, id: 9, head: &[6; 14] }), context);
        assert_eq!(&enc(Control::Stats { token: 1, json: b"{}" })[..], b"\x5B\0\0\0\x01\0\x02{}");
    }

    #[test]
    fn mapped_v4_is_canonical() {
        let mut b = Buf::new();
        put_end(&mut b, "[::ffff:10.0.0.1]:80".parse().unwrap());
        assert_eq!(b[..], [4, 10, 0, 0, 1, 0, 80]);
        assert_eq!(get_end(&b), Some(("10.0.0.1:80".parse().unwrap(), 7)));
        assert_eq!(get_end(&[5, 1, 2, 3, 4, 5, 6, 7]), None);
        assert_eq!(get_end(&[]), None);
    }

    #[test]
    fn oversize_is_refused() {
        let big = [0u8; 2000];
        assert!(Control::Stream { offset: 0, data: &big }.encode().is_none());
        assert!(Control::Stream { offset: 0, data: &big[..ROOM - STREAM_LEN] }.encode().is_some());
        assert!(Control::Stats { token: 0, json: &big }.encode().is_none());
        assert!(Control::Ping { token: 0, flags: 0, extra: 60_000 }.encode().is_none());
        assert!(Control::Paths { flags: 0, want: 0, ends: vec!["[::1]:1".parse().unwrap(); 200] }.encode().is_none());
        assert!(Control::Paths { flags: 0, want: 0, ends: vec!["[::1]:1".parse().unwrap(); 80] }.encode().is_some());
    }

    #[test]
    fn padding_length() {
        let mut seen = [false; 41];
        for _ in 0..3000 {
            let mut b = Control::Close { reason: 0 }.encode().unwrap();
            pad(&mut b, 1400);
            seen[b.len() - 2] = true;
        }
        assert!(seen.iter().all(|x| *x));
        let mut b = Control::Close { reason: 0 }.encode().unwrap();
        for _ in 0..100 {
            pad(&mut b, 20);
            assert!(b.len() <= 20);
            b.resize(2);
        }
        let mut b = Control::Ping { token: 0, flags: 1, extra: 1000 }.encode().unwrap();
        pad(&mut b, 1400);
        assert_eq!(b.len(), 1012);
    }

    #[test]
    fn random_bytes() {
        let mut rng = Rng(1);
        let mut b = [0u8; 300];
        let mut ok = 0;
        for _ in 0..300_000 {
            let n = rng.below(b.len() as u64) as usize;
            b[..n].iter_mut().for_each(|x| *x = rng.next() as u8);
            if n > 0 {
                b[0] = 0x50 + rng.below(16) as u8;
            }
            let c = Control::decode(&b[..n]);
            if let Some(c) = c {
                ok += 1;
                // 能解开的，重新编码后再解应当一致。
                let again = c.encode().unwrap();
                assert_eq!(Control::decode(&again), Some(c));
            }
            get_end(&b[..n]);
        }
        assert!(ok > 10_000);
    }
}
