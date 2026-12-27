//! 本机回环上每个 UDP 包的收发开销，与原型的写法（已 connect 的套接字、不取来源地址）对照。只作参考：
//! 回环的发送开销里包含了内核投递给接收端的部分。“带地址”是原型的写法改成不 connect、逐批给出目的地址、
//! 逐包取来源地址，用来看出差别有多少来自内核。
//!
//! 用法：cargo run --release -p wwg-carrier --example udp_bench [每包字节数] [套接字个数]
#[cfg(target_os = "linux")]
mod bench {
    use std::net::{SocketAddr, UdpSocket};
    use std::os::fd::AsRawFd;
    use wwg_base::Buf;
    use wwg_carrier::{Net, NetOpts, SockId};

    const ROUNDS: usize = 4000;
    const BURST: usize = 240; // 每轮的包数，相当于 1 Gbps 下的 2.8 ms

    /// 本线程用掉的 CPU 时间，纳秒。
    fn cpu() -> f64 {
        let mut t = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        // 安全性：只写入局部变量。
        unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut t) };
        t.tv_sec as f64 * 1e9 + t.tv_nsec as f64
    }

    /// 原型的写法，只保留收发本身。
    struct Old {
        buf: Vec<u8>,
        seg: usize,
        fd: i32,
        bufs: Vec<Buf>,
        iov: Vec<libc::iovec>,
        msg: Vec<libc::mmsghdr>,
        names: Vec<libc::sockaddr_in>, // connect 过的套接字用不到，为空
        to: libc::sockaddr_in,
    }
    fn sockaddr(a: SocketAddr) -> libc::sockaddr_in {
        let SocketAddr::V4(a) = a else { panic!("只测 IPv4") };
        // 安全性：纯数据结构，全零有效。
        let mut s: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        s.sin_family = libc::AF_INET as _;
        s.sin_port = a.port().to_be();
        s.sin_addr.s_addr = u32::from_ne_bytes(a.ip().octets());
        s
    }
    impl Old {
        fn new(named: bool) -> Old {
            let mut bufs: Vec<Buf> = (0..64).map(|_| Buf::new()).collect();
            let mut iov: Vec<libc::iovec> = bufs.iter_mut().map(|b| libc::iovec { iov_base: b.rx().cast(), iov_len: Buf::RX_LEN }).collect();
            let blank = sockaddr("0.0.0.0:0".parse().unwrap());
            let mut names = vec![blank; if named { 64 } else { 0 }];
            let mut msg: Vec<libc::mmsghdr> = iov
                .iter_mut()
                .map(|v| {
                    // 安全性：纯数据结构，全零有效。
                    let mut m: libc::mmsghdr = unsafe { std::mem::zeroed() };
                    m.msg_hdr.msg_iov = v;
                    m.msg_hdr.msg_iovlen = 1;
                    m
                })
                .collect();
            for (m, n) in msg.iter_mut().zip(&mut names) {
                m.msg_hdr.msg_name = (&raw mut *n).cast();
                m.msg_hdr.msg_namelen = 16;
            }
            Old { buf: Vec::with_capacity(70_000), seg: 0, fd: -1, bufs, iov, msg, names, to: blank }
        }
        fn slot(&mut self, fd: i32, len: usize) -> &mut [u8] {
            if fd != self.fd {
                self.flush();
                self.fd = fd;
            }
            let full = self.buf.len() + len > 64_000 || (self.seg > 0 && self.buf.len() / self.seg >= 60);
            if self.seg != 0 && (len > self.seg || full || !self.buf.len().is_multiple_of(self.seg)) {
                self.flush();
            }
            if self.seg == 0 {
                self.seg = len;
            }
            let at = self.buf.len();
            self.buf.resize(at + len, 0);
            &mut self.buf[at..]
        }
        fn flush(&mut self) {
            if self.seg == 0 {
                return;
            }
            // 安全性：指针都指向本函数里有效的对象，长度与之相符。
            unsafe {
                let mut iov = libc::iovec { iov_base: self.buf.as_mut_ptr().cast(), iov_len: self.buf.len() };
                let mut ctl = [0u64; 4];
                let mut m: libc::msghdr = std::mem::zeroed();
                m.msg_iov = &mut iov;
                m.msg_iovlen = 1;
                if !self.names.is_empty() {
                    m.msg_name = (&raw mut self.to).cast();
                    m.msg_namelen = 16;
                }
                if self.buf.len() > self.seg {
                    m.msg_control = ctl.as_mut_ptr().cast();
                    m.msg_controllen = libc::CMSG_SPACE(2) as _;
                    let c = libc::CMSG_FIRSTHDR(&m);
                    (*c).cmsg_level = libc::SOL_UDP;
                    (*c).cmsg_type = libc::UDP_SEGMENT;
                    (*c).cmsg_len = libc::CMSG_LEN(2) as _;
                    *libc::CMSG_DATA(c).cast::<u16>() = self.seg as u16;
                }
                libc::sendmsg(self.fd, &m, 0);
            }
            self.buf.clear();
            self.seg = 0;
        }
        fn recv(&mut self, fd: i32) -> usize {
            // 安全性：描述表里的指针指向 iov 和 bufs，二者都还在。
            unsafe { libc::recvmmsg(fd, self.msg.as_mut_ptr(), 64, libc::MSG_DONTWAIT, std::ptr::null_mut()) }.max(0) as usize
        }
        fn take(&mut self, i: usize) -> Buf {
            let mut b = Buf::new();
            self.iov[i].iov_base = b.rx().cast();
            std::mem::replace(&mut self.bufs[i], b)
        }
    }

    struct Cost {
        tx: f64,
        rx: f64,
        got: usize,
    }

    fn old(len: usize, count: usize, named: bool) -> Cost {
        let pairs: Vec<(UdpSocket, UdpSocket)> = (0..count)
            .map(|_| {
                let (a, b) = (UdpSocket::bind("127.0.0.1:0").unwrap(), UdpSocket::bind("127.0.0.1:0").unwrap());
                if !named {
                    a.connect(b.local_addr().unwrap()).unwrap();
                    b.connect(a.local_addr().unwrap()).unwrap();
                }
                b.set_nonblocking(true).unwrap();
                let v: i32 = 16 << 20;
                // 安全性：指针和长度描述同一个 i32。
                unsafe { libc::setsockopt(b.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, (&raw const v).cast(), 4) };
                (a, b)
            })
            .collect();
        let to: Vec<libc::sockaddr_in> = pairs.iter().map(|p| sockaddr(p.1.local_addr().unwrap())).collect();
        let mut o = Old::new(named);
        let mut c = Cost { tx: 0.0, rx: 0.0, got: 0 };
        for r in 0..ROUNDS {
            let t0 = cpu();
            for i in 0..BURST {
                let at = (r + i / 8) % count;
                o.slot(pairs[at].0.as_raw_fd(), len)[..8].copy_from_slice(&(i as u64).to_be_bytes());
                o.to = to[at];
            }
            o.flush();
            let t1 = cpu();
            for (_, b) in &pairs {
                loop {
                    let n = o.recv(b.as_raw_fd());
                    (0..n).for_each(|i| drop(o.take(i)));
                    c.got += n;
                    if n < 64 {
                        break;
                    }
                }
            }
            c.tx += t1 - t0;
            c.rx += cpu() - t1;
        }
        c
    }

    fn new(len: usize, count: usize) -> Cost {
        let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let (mut a, mut b) = (Net::new(NetOpts::default()).unwrap(), Net::new(NetOpts::default()).unwrap());
        let pairs: Vec<(SockId, SocketAddr)> = (0..count)
            .map(|_| {
                let s = b.open_udp(any).unwrap();
                (a.open_udp(any).unwrap(), b.local(s).unwrap())
            })
            .collect();
        let mut c = Cost { tx: 0.0, rx: 0.0, got: 0 };
        for r in 0..ROUNDS {
            let t0 = cpu();
            for i in 0..BURST {
                let (s, to) = pairs[(r + i / 8) % count];
                a.tx.slot(s, to, 0, len).unwrap()[..8].copy_from_slice(&(i as u64).to_be_bytes());
            }
            a.tx.flush();
            let t1 = cpu();
            while c.got < (r + 1) * BURST {
                b.wait(0.0);
                while let Some(x) = b.recv() {
                    c.got += x.pkts.len();
                    x.pkts.iter_mut().for_each(|p| drop(std::mem::take(&mut p.buf)));
                }
            }
            c.tx += t1 - t0;
            c.rx += cpu() - t1;
        }
        c
    }

    pub fn main() {
        let a: Vec<usize> = std::env::args().skip(1).filter_map(|x| x.parse().ok()).collect();
        let (len, count) = (a.first().copied().unwrap_or(1452), a.get(1).copied().unwrap_or(1).max(1));
        println!("每包 {len} 字节，{count} 对套接字，共 {} 包", ROUNDS * BURST);
        println!("写法      发送 ns/包  接收 ns/包  收到");
        for _ in 0..3 {
            for (name, c) in [("原型  ", old(len, count, false)), ("带地址", old(len, count, true)), ("本库  ", new(len, count))] {
                let n = (ROUNDS * BURST) as f64;
                println!("{name}   {:9.0}  {:9.0}   {:5.1}%", c.tx / n, c.rx / n, c.got as f64 / n * 100.0);
            }
        }
    }
}

#[cfg(target_os = "linux")]
use bench::main;
#[cfg(not(target_os = "linux"))]
fn main() {}
