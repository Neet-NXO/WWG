//! 合并接收（UDP GRO）：内核把同一来源、等长的相邻数据报合成一大块，经过协议栈和系统调用都只算一次。
//!
//! 只有包又多又连续时才合得起来；合不起来时每个包一次系统调用，反而更慢。所以先试一阵，不划算就关掉，隔一段时间再试。
use super::*;
use crate::Pkt;
use std::io;
use std::os::fd::RawFd;
use wwg_base::Buf;

/// 每这么多次系统调用评估一次。
const SPAN: u32 = 256;
/// 平均每次取到这么多个数据报，才值得打开。
const BUSY: u32 = 8;
/// 打开后，平均每块至少要有这么多个。
const WORTH: u32 = 4;
/// 不划算时，隔这么多次评估再试，每次加倍。
const REST: u32 = 16;

#[derive(Clone, Copy, PartialEq, Debug)]
enum Mode {
    Off,
    On,
    /// 已经关掉，但队列里可能还有合好的块，按大块读完为止。
    Ending,
}

pub struct Gro {
    mode: Mode,
    calls: u32,
    pkts: u32,
    wait: u32,
    rest: u32,
}
impl Gro {
    pub fn new() -> Gro {
        Gro { mode: Mode::Off, calls: 0, pkts: 0, wait: 0, rest: REST }
    }
    /// 现在是否要按大块读。
    pub fn on(&self) -> bool {
        self.mode != Mode::Off
    }
    /// 记下一次系统调用取到了几个，到时候决定开关。
    pub fn note(&mut self, fd: RawFd, n: usize) {
        (self.calls, self.pkts) = (self.calls + 1, self.pkts + n as u32);
        if self.calls < SPAN {
            return;
        }
        let mean = self.pkts / self.calls;
        (self.calls, self.pkts) = (0, 0);
        match self.mode {
            Mode::Off if self.wait > 0 => self.wait -= 1,
            Mode::Off if mean >= BUSY => match set(fd, libc::SOL_UDP, libc::UDP_GRO, 1) {
                Ok(()) => self.mode = Mode::On,
                Err(_) => self.wait = u32::MAX, // 内核不支持
            },
            Mode::On if mean >= WORTH => self.rest = REST,
            Mode::On if set(fd, libc::SOL_UDP, libc::UDP_GRO, 0).is_ok() => {
                (self.mode, self.wait) = (Mode::Ending, self.rest);
                self.rest = (self.rest * 2).min(1 << 14);
            }
            _ => {}
        }
    }
    /// 队列读空了。
    pub fn empty(&mut self) {
        if self.mode == Mode::Ending {
            self.mode = Mode::Off;
        }
    }
}

/// 读出一块，切开后追加到 pkts 的第 n 个起，返回个数。block 至少 64 KB。
pub fn recv(fd: RawFd, block: &mut [u8], pkts: &mut Vec<Pkt>, n: usize) -> io::Result<usize> {
    let mut name = empty_name();
    let mut iov = libc::iovec { iov_base: block.as_mut_ptr().cast(), iov_len: block.len() };
    // 安全性：msghdr 是纯数据，全零有效；各指针指向的对象在调用期间有效，长度与之相符；
    // 控制信息由内核填写，按 CMSG_* 宏给出的位置读取。
    let (len, seg) = unsafe {
        let mut ctl = [0u64; 8];
        let mut m: libc::msghdr = std::mem::zeroed();
        m.msg_name = (&raw mut name).cast();
        m.msg_namelen = NAME;
        m.msg_iov = &mut iov;
        m.msg_iovlen = 1;
        m.msg_control = ctl.as_mut_ptr().cast();
        m.msg_controllen = size_of_val(&ctl) as _;
        let len = libc::recvmsg(fd, &mut m, libc::MSG_DONTWAIT);
        if len < 0 {
            return Err(io::Error::last_os_error());
        }
        let (len, mut seg) = (len as usize, len as usize);
        let mut c = libc::CMSG_FIRSTHDR(&m);
        while !c.is_null() {
            if ((*c).cmsg_level, (*c).cmsg_type) == (libc::SOL_UDP, libc::UDP_GRO) {
                seg = libc::CMSG_DATA(c).cast::<libc::c_int>().read_unaligned() as usize;
            }
            c = libc::CMSG_NXTHDR(&m, c);
        }
        (len, seg.max(1))
    };
    let from = from_name(&name);
    let count = len.div_ceil(seg).max(1); // 空数据报也算一个
    if pkts.len() < n + count {
        pkts.resize_with(n + count, Pkt::default);
    }
    for (i, p) in pkts[n..n + count].iter_mut().enumerate() {
        let d = &block[i * seg..len.min((i + 1) * seg)];
        let d = if d.len() <= Buf::RX_LEN { d } else { &[] };
        p.buf.datagram(d.len()).copy_from_slice(d);
        (p.from, p.len) = (from, d.len() as u16);
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::NetOpts;

    /// 合并接收时内容、顺序、长度都不变；自动打开，合不起来就自动关掉，换挡时一个不少。
    #[test]
    fn same_as_plain() {
        let any = "127.0.0.1:0".parse().unwrap();
        let (mut a, mut b) = (Udp::bind(any, &NetOpts::default()).unwrap(), Udp::bind(any, &NetOpts::default()).unwrap());
        let (to, mut rx) = (b.local().unwrap(), Rx::new());
        let (mut sent, mut got, mut modes) = (0u32, 0u32, vec![]);
        let mut check = |b: &mut Udp, sent: u32| {
            while let Ok((n, _)) = b.recv(&mut rx) {
                for p in &mut rx.pkts[..n] {
                    let d = p.buf.datagram(p.len as usize);
                    assert_eq!(d[..4], got.to_be_bytes());
                    assert!(d[4..].iter().all(|x| *x == got as u8) && d.len() == size(got));
                    got += 1;
                }
                if modes.last() != b.gro.as_ref().map(|g| &g.mode) {
                    modes.extend(b.gro.as_ref().map(|g| g.mode));
                }
            }
            assert_eq!(got, sent);
        };
        // 每批 40 个，最后一个短一些
        fn size(i: u32) -> usize {
            if i % 40 == 39 { 700 } else { 1300 }
        }
        for step in 0..3000 {
            let data: Vec<u8> = (sent..sent + 40).flat_map(|i| [&i.to_be_bytes()[..], &vec![i as u8; size(i) - 4]].concat()).collect();
            // 前一半成批发，后一半逐个发
            let seg = if step < 1500 { 1300 } else { 0 };
            if seg > 0 {
                a.send(to, &data, seg, &mut |f, n, l| panic!("{f:?} {n} {l}"));
            } else {
                for d in data.chunks(1300) {
                    a.send(to, d, d.len(), &mut |f, n, l| panic!("{f:?} {n} {l}"));
                }
            }
            sent += 40;
            check(&mut b, sent);
        }
        modes.retain(|m| *m != Mode::Ending); // 可能在一次调用里就读完了
        assert_eq!(modes, [Mode::Off, Mode::On, Mode::Off]);
        assert_eq!(b.recv(&mut rx).err().map(|e| e.kind()), Some(io::ErrorKind::WouldBlock));
    }
}
