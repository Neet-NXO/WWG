//! 只看内层包头的几个判断。
use wwg_base::Buf;

/// 内层帧去掉尾部填充后的长度：IP 包按头里的长度截断，其他帧不带填充。
pub fn frame_len(p: &[u8]) -> usize {
    let n = match p {
        [a, _, h, l, ..] if a >> 4 == 4 => u16::from_be_bytes([*h, *l]) as usize,
        [a, _, _, _, h, l, ..] if a >> 4 == 6 => u16::from_be_bytes([*h, *l]) as usize + 40,
        _ => 0,
    };
    if n == 0 { p.len() } else { n.min(p.len()) }
}

/// 帧里的 IP 包：以太帧跳过以太头。
pub fn ip(p: &[u8]) -> &[u8] {
    match p {
        [0x10, rest @ ..] if rest.len() > 14 && matches!(rest[12..14], [0x08, 0x00] | [0x86, 0xdd]) => &rest[14..],
        _ => p,
    }
}

/// TCP 头的位置；不是 TCP、是分片或带 IPv6 扩展头时返回 None。
pub fn tcp_at(p: &[u8]) -> Option<usize> {
    let at = match p.first()? >> 4 {
        4 if *p.get(9)? == 6 && p[6] & 0x3f == 0 && p[7] == 0 => (p[0] & 15) as usize * 4,
        6 if *p.get(6)? == 6 => 40,
        _ => return None,
    };
    (at >= 20 && p.len() >= at + 20).then_some(at)
}

/// 是否为 TCP 握手包（SYN 或 SYN-ACK）。
pub fn is_syn(p: &[u8]) -> bool {
    tcp_at(p).is_some_and(|at| p[at + 13] & 2 != 0)
}

/// 前面缺包时也不必等的包：
/// 只含确认的 TCP 包，确认号是累计的，先后颠倒没有害处；
/// 不是 TCP 的小包，例如语音、游戏、DNS、ping，它们怕等，不怕偶尔颠倒。
pub fn is_urgent(p: &[u8]) -> bool {
    match tcp_at(p) {
        Some(at) => p[at + 13] & 0x17 == 0x10 && p.len() == at + (p[at + 12] >> 4) as usize * 4,
        None => matches!(p.first(), Some(x) if matches!(x >> 4, 4 | 6)) && p.len() <= 256 && !is_tcp(p),
    }
}
fn is_tcp(p: &[u8]) -> bool {
    match p[0] >> 4 {
        4 => p.get(9) == Some(&6),
        _ => p.get(6) == Some(&6),
    }
}

/// 源符号里的内层帧。
pub fn frame(sym: &Buf) -> &[u8] {
    sym.get(2..).unwrap_or(&[])
}

pub fn be40(b: &[u8]) -> u64 {
    b[..5].iter().fold(0, |a, &x| a << 8 | x as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lengths_never_exceed_input() {
        assert_eq!(frame_len(&[0x45, 0, 0, 3, 9, 9]), 3);
        assert_eq!(frame_len(&[0x45, 0, 255, 255, 9]), 5);
        assert_eq!(frame_len(&[0x90, 1, 2]), 3);
        assert_eq!(frame_len(&[0x45]), 1);
        assert_eq!(frame_len(&[]), 0);
        assert!(!is_urgent(&[]) && !is_syn(&[0x45; 10]));
    }
}
