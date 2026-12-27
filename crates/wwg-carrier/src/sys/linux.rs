//! Linux 与安卓：recvmmsg、UDP 分段卸载（GSO）与合并接收（GRO）、epoll。
#[path = "gro.rs"]
mod gro;

use super::*;
use crate::{BATCH, NetOpts, Pkt};
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use std::io;
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::Arc;
use wwg_base::{Buf, Watch};

/// 某条路由上不能用 GSO 时，先逐包发这么多批，再试一次：换了网卡之后可能又支持了。
const RETRY: u32 = 4096;
const NEVER: u32 = u32::MAX;

pub struct Udp {
    sock: Socket,
    v6: bool,
    raw: bool,
    plain: u32, // 还要逐包发多少批；NEVER 表示内核不支持 GSO
    gro: Option<gro::Gro>,
}

/// 发到另一端的包不能再进隧道，所以标记或网卡设不上时要报错，不能悄悄继续。
pub fn tag(s: SockRef<'_>, _v6: bool, o: &NetOpts) -> io::Result<()> {
    if o.mark != 0 {
        s.set_mark(o.mark)?;
    }
    if o.protect.is_some_and(|f| !f(s.as_raw_fd())) {
        return Err(io::Error::other("系统没有让这个套接字绕开隧道"));
    }
    match &o.device {
        Some(d) => s.bind_device(Some(d.as_bytes())),
        None => Ok(()),
    }
}

/// 都是优化，不支持时照常使用。
pub fn tune(s: &TcpStream) {
    let _ = s.set_nodelay(true);
    let _ = set(s.as_raw_fd(), libc::IPPROTO_TCP, libc::TCP_NOTSENT_LOWAT, crate::stream::UNSENT);
    let _ = set(s.as_raw_fd(), libc::IPPROTO_TCP, libc::TCP_USER_TIMEOUT, crate::stream::DEAD * 1000);
    let _ = set_bytes(s.as_raw_fd(), libc::IPPROTO_TCP, libc::TCP_CONGESTION, b"bbr");
}

impl Udp {
    fn new(v6: bool, raw: Option<u8>, o: &NetOpts) -> io::Result<Udp> {
        let (ty, proto) = raw.map_or((Type::DGRAM, Protocol::UDP), |p| (Type::RAW, Protocol::from(p as i32)));
        let sock = Socket::new(if v6 { Domain::IPV6 } else { Domain::IPV4 }, ty, Some(proto))?;
        sock.set_nonblocking(true)?;
        tag(SockRef::from(&sock), v6, o)?;
        let fd = sock.as_raw_fd();
        // PROBE：不分片，也不受内核缓存的路径 MTU 限制；路径 MTU 由上层自己探测。
        if v6 {
            set(fd, libc::IPPROTO_IPV6, libc::IPV6_MTU_DISCOVER, libc::IPV6_PMTUDISC_PROBE)?;
        } else {
            set(fd, libc::IPPROTO_IP, libc::IP_MTU_DISCOVER, libc::IP_PMTUDISC_PROBE)?;
        }
        let size = o.buffer.min(1 << 30) as i32;
        for (force, plain) in [(libc::SO_RCVBUFFORCE, libc::SO_RCVBUF), (libc::SO_SNDBUFFORCE, libc::SO_SNDBUF)] {
            if set(fd, libc::SOL_SOCKET, force, size).is_err() {
                let _ = set(fd, libc::SOL_SOCKET, plain, size);
            }
        }
        let gso = raw.is_none() && set(fd, libc::SOL_UDP, libc::UDP_SEGMENT, 0).is_ok();
        Ok(Udp { sock, v6, raw: raw.is_some(), plain: if gso { 0 } else { NEVER }, gro: raw.is_none().then(gro::Gro::new) })
    }
    pub fn bind(at: SocketAddr, o: &NetOpts) -> io::Result<Udp> {
        let u = Udp::new(at.is_ipv6(), None, o)?;
        if u.v6 {
            u.sock.set_only_v6(true)?;
        }
        u.sock.bind(&at.into())?;
        Ok(u)
    }
    pub fn raw(v6: bool, proto: u8, o: &NetOpts) -> io::Result<Udp> {
        Udp::new(v6, Some(proto), o)
    }
    pub fn local(&self) -> Option<SocketAddr> {
        self.sock.local_addr().ok()?.as_socket()
    }

    /// 取一批，返回（个数，是否已读空）。被截断的（比任何合法数据报都长）长度记为 0。
    pub fn recv(&mut self, rx: &mut Rx) -> io::Result<(usize, bool)> {
        let fd = self.sock.as_raw_fd();
        if let Some(g) = self.gro.as_mut().filter(|g| g.on()) {
            return rx.blocks(fd, g);
        }
        let strip = self.raw && !self.v6;
        rx.ready(strip);
        // 安全性：描述表里的指针都指向 rx 自己的数组和缓冲，ready 刚刚核对过；长度与表长一致。
        let n = unsafe { libc::recvmmsg(fd, rx.msgs.as_mut_ptr(), BATCH as _, libc::MSG_DONTWAIT as _, std::ptr::null_mut()) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let n = n as usize;
        for i in 0..n {
            let (m, p) = (&mut rx.msgs[i], &mut rx.pkts[i]);
            let whole = m.msg_hdr.msg_flags & libc::MSG_TRUNC == 0;
            let mut len = if whole { m.msg_len as usize } else { 0 };
            if strip {
                len = body(&rx.heads[i], len, &mut p.buf);
            }
            p.len = len as u16;
            p.from = from_name(&rx.names[i]);
            m.msg_hdr.msg_namelen = NAME; // 内核只改动这一个输入字段
        }
        rx.give(n);
        if let Some(g) = &mut self.gro {
            g.note(fd, n);
        }
        Ok((n, n < BATCH))
    }

    /// 发出 data，每 seg 字节一个数据报，末段可以更短；最多 BATCH 段。失败的以（原因，个数，长度）报给 lost。
    pub fn send(&mut self, mut to: SocketAddr, data: &[u8], seg: usize, lost: &mut impl FnMut(Fault, usize, usize)) {
        if self.raw {
            to.set_port(0); // IPv6 原始套接字会把端口当成协议号核对
        }
        let (mut name, len) = to_name(to);
        let mut suspect = false;
        if data.len() > seg {
            if self.plain == 0 {
                let Err(e) = self.burst(&mut name, len, data, seg) else { return };
                match fault(&e) {
                    f @ (Fault::Full | Fault::Unreachable) => return lost(f, data.len().div_ceil(seg), seg),
                    f => suspect = f == Fault::Unsupported,
                }
            } else if self.plain != NEVER {
                self.plain -= 1;
            }
        }
        // 旧内核在分段超过网卡 MTU 时也报 EINVAL，因此逐包发成功了才算是不支持 GSO。
        let (sent, big) = self.each(&mut name, len, data, seg, lost);
        if suspect && sent && !big {
            self.plain = RETRY;
        }
    }
    fn burst(&self, name: &mut Name, len: libc::socklen_t, data: &[u8], seg: usize) -> io::Result<()> {
        // 安全性：msghdr 是纯数据结构，全零有效；各指针指向的对象在调用期间都有效，内核只读取；
        // 控制信息的长度由 CMSG_SPACE 算出（24 字节），小于 ctl。
        let n = unsafe {
            let mut iov = libc::iovec { iov_base: data.as_ptr().cast_mut().cast(), iov_len: data.len() };
            let mut ctl = [0u64; 4];
            let mut m: libc::msghdr = std::mem::zeroed();
            m.msg_name = (&raw mut *name).cast();
            m.msg_namelen = len;
            m.msg_iov = &mut iov;
            m.msg_iovlen = 1;
            m.msg_control = ctl.as_mut_ptr().cast();
            m.msg_controllen = libc::CMSG_SPACE(2) as _;
            let c = libc::CMSG_FIRSTHDR(&m);
            (*c).cmsg_level = libc::SOL_UDP;
            (*c).cmsg_type = libc::UDP_SEGMENT;
            (*c).cmsg_len = libc::CMSG_LEN(2) as _;
            libc::CMSG_DATA(c).cast::<u16>().write_unaligned(seg as u16);
            libc::sendmsg(self.sock.as_raw_fd(), &m, 0)
        };
        if n < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }
    /// 逐个数据报发送。返回（有没有发出去的，有没有超过 MTU 的）。
    fn each(&self, name: &mut Name, len: libc::socklen_t, data: &[u8], seg: usize, lost: &mut impl FnMut(Fault, usize, usize)) -> (bool, bool) {
        let (mut sent, mut big) = (false, false);
        if data.len() <= seg {
            // 安全性：地址和数据在调用期间有效，长度与之相符。
            let n = unsafe { libc::sendto(self.sock.as_raw_fd(), data.as_ptr().cast(), data.len(), 0, (&raw const *name).cast(), len) };
            if n < 0 {
                let f = fault(&io::Error::last_os_error());
                lost(f, 1, data.len());
                big = f == Fault::Big;
            }
            return (n >= 0, big);
        }
        // 安全性：两种结构都是纯数据，全零有效。
        let (mut iov, mut msg): ([libc::iovec; BATCH], [libc::mmsghdr; BATCH]) = unsafe { std::mem::zeroed() };
        let mut n = 0;
        for ((d, v), m) in data.chunks(seg).zip(&mut iov).zip(&mut msg) {
            *v = libc::iovec { iov_base: d.as_ptr().cast_mut().cast(), iov_len: d.len() };
            m.msg_hdr.msg_name = (&raw mut *name).cast();
            m.msg_hdr.msg_namelen = len;
            m.msg_hdr.msg_iov = v;
            m.msg_hdr.msg_iovlen = 1;
            n += 1;
        }
        let mut at = 0;
        while at < n {
            // 安全性：at < n，描述表里的前 n 项都已填好，指向的对象在调用期间有效。
            let k = unsafe { libc::sendmmsg(self.sock.as_raw_fd(), msg.as_mut_ptr().add(at), (n - at) as _, 0) };
            if k > 0 {
                sent = true;
                at += k as usize;
                continue;
            }
            let size = iov[at].iov_len;
            // 队列满或不可达时，同一目的地的其余包也一样；超过 MTU 时，不比它短的也一样。
            let skip = match fault(&io::Error::last_os_error()) {
                f @ (Fault::Full | Fault::Unreachable) => (f, n - at),
                Fault::Big => (Fault::Big, iov[at..n].iter().take_while(|v| v.iov_len >= size).count()),
                f => (f, 1),
            };
            big |= skip.0 == Fault::Big;
            lost(skip.0, skip.1, size);
            at += skip.1;
        }
        (sent, big)
    }
}

/// IPv4 原始套接字连 IP 头一起给出：前 20 字节在 head，其余在 buf。返回去掉整个 IP 头之后的长度。
fn body(head: &[u8; 20], len: usize, buf: &mut Buf) -> usize {
    let hl = (head[0] & 15) as usize * 4;
    if hl < 20 || len < hl {
        return 0;
    }
    if hl > 20 {
        buf.datagram(len - 20).copy_within(hl - 20.., 0);
    }
    len - hl
}

pub struct Rx {
    pub pkts: Vec<Pkt>,
    used: usize, // 上次交出的个数；这些缓冲可能被取走或调换
    strip: bool,
    // 描述表只建一次：每次只收一两个包时，反复清零整张表比收包本身还贵。
    // msgs 里的指针指向另外几个数组，它们建好后不再增减。
    msgs: Box<[libc::mmsghdr]>,
    iovs: Box<[[libc::iovec; 2]]>, // 每个包两段：IPv4 头（只有原始套接字用）、内容
    names: Box<[Name]>,
    heads: Box<[[u8; 20]]>,
    block: Vec<u8>, // 合并接收用，第一次用到时才分配
}
impl Rx {
    pub fn new() -> Rx {
        // 安全性：以下都是纯数据结构，全零有效。
        let (msg, iov): (libc::mmsghdr, libc::iovec) = unsafe { std::mem::zeroed() };
        let mut r = Rx {
            pkts: (0..BATCH).map(|_| Pkt::default()).collect(),
            used: BATCH,
            strip: true, // 与第一次调用 ready 时不同，届时填好
            msgs: vec![msg; BATCH].into(),
            iovs: vec![[iov; 2]; BATCH].into(),
            names: vec![empty_name(); BATCH].into(),
            heads: vec![[0; 20]; BATCH].into(),
            block: vec![],
        };
        for (((m, v), n), h) in r.msgs.iter_mut().zip(&mut r.iovs).zip(&mut r.names).zip(&mut r.heads) {
            v[0] = libc::iovec { iov_base: h.as_mut_ptr().cast(), iov_len: h.len() };
            m.msg_hdr.msg_name = (&raw mut *n).cast();
            m.msg_hdr.msg_namelen = NAME;
        }
        r.shape(false);
        r
    }
    /// 按大块读，凑够一批为止。
    fn blocks(&mut self, fd: RawFd, g: &mut gro::Gro) -> io::Result<(usize, bool)> {
        self.block.resize(1 << 16, 0);
        let mut n = 0;
        while n < BATCH && g.on() {
            match gro::recv(fd, &mut self.block, &mut self.pkts, n) {
                Ok(k) => {
                    n += k;
                    g.note(fd, k);
                }
                Err(e) => {
                    if e.kind() == io::ErrorKind::WouldBlock {
                        g.empty();
                    }
                    self.give(n);
                    // 已取到的先交出去；错误若还在，下次会再报告。
                    return if n > 0 { Ok((n, true)) } else { Err(e) };
                }
            }
        }
        self.give(n);
        Ok((n, false))
    }
    fn shape(&mut self, strip: bool) {
        self.strip = strip;
        for (m, v) in self.msgs.iter_mut().zip(&mut self.iovs) {
            let v = if strip { &mut v[..] } else { &mut v[1..] };
            m.msg_hdr.msg_iovlen = v.len() as _;
            m.msg_hdr.msg_iov = v.as_mut_ptr();
        }
    }
    /// 前 n 个已交给上层。
    pub fn give(&mut self, n: usize) {
        self.used = self.used.max(n);
    }
    /// 补上被取走的缓冲，让描述表指向现在的缓冲。
    fn ready(&mut self, strip: bool) {
        if self.strip != strip {
            self.shape(strip);
        }
        for (p, v) in self.pkts.iter_mut().zip(&mut self.iovs).take(self.used) {
            v[1] = libc::iovec { iov_base: p.buf.rx().cast(), iov_len: Buf::RX_LEN };
        }
        self.used = 0;
    }
}

pub struct Poller {
    ep: OwnedFd,
    wake: Arc<OwnedFd>,
    timer: Option<OwnedFd>, // 没有 epoll_pwait2 时用它得到亚毫秒的精度
    events: Vec<libc::epoll_event>,
}
const WAKE: u64 = u64::MAX;

fn owned(fd: RawFd) -> io::Result<OwnedFd> {
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // 安全性：刚由系统调用返回的描述符，没有别人持有。
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// 内核的 64 位时间，各架构一致；libc 的 timespec 在 32 位系统上未必是。
#[repr(C)]
struct Span(i64, i64);

impl Poller {
    pub fn new() -> io::Result<Poller> {
        // 安全性：以下三个调用只传标量。
        let (ep, wake) = unsafe {
            // 本线程的定时误差默认 50 µs，降到 1 µs。
            libc::prctl(libc::PR_SET_TIMERSLACK, 1000 as libc::c_ulong);
            (owned(libc::epoll_create1(libc::EPOLL_CLOEXEC))?, owned(libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK))?)
        };
        let mut p = Poller { ep, wake: Arc::new(wake), timer: None, events: vec![libc::epoll_event { events: 0, u64: 0 }; 256] };
        // 边沿触发：每次写入都会唤醒一次，不必把计数读掉。
        p.ctl(p.wake.as_raw_fd(), libc::EPOLLIN | libc::EPOLLET, WAKE)?;
        // 安卓的应用沙箱遇到不认识的系统调用会直接杀掉进程，不能试探。
        if cfg!(target_os = "android") {
            p.use_timer()?;
        }
        Ok(p)
    }
    fn use_timer(&mut self) -> io::Result<()> {
        // 安全性：只传标量。
        let t = owned(unsafe { libc::timerfd_create(libc::CLOCK_MONOTONIC, libc::TFD_CLOEXEC | libc::TFD_NONBLOCK) })?;
        self.ctl(t.as_raw_fd(), libc::EPOLLIN | libc::EPOLLET, WAKE)?;
        self.timer = Some(t);
        Ok(())
    }
    fn ctl(&self, fd: RawFd, events: i32, token: u64) -> io::Result<()> {
        let mut e = libc::epoll_event { events: events as u32, u64: token };
        // 安全性：e 在调用期间有效。
        match unsafe { libc::epoll_ctl(self.ep.as_raw_fd(), libc::EPOLL_CTL_ADD, fd, &mut e) } {
            0 => Ok(()),
            _ => Err(io::Error::last_os_error()),
        }
    }
    pub fn add(&mut self, s: Source<'_>, token: u32) -> io::Result<()> {
        const EDGE: i32 = libc::EPOLLIN | libc::EPOLLOUT | libc::EPOLLRDHUP | libc::EPOLLET;
        match s {
            Source::Udp(u) => self.ctl(u.sock.as_raw_fd(), libc::EPOLLIN, token as u64),
            Source::Listen(l) => self.ctl(l.as_raw_fd(), libc::EPOLLIN | libc::EPOLLET, token as u64),
            Source::Stream(s) => self.ctl(s.as_raw_fd(), EDGE, token as u64),
        }
    }
    pub fn watch(&mut self, w: Watch) -> io::Result<()> {
        self.ctl(w, libc::EPOLLIN, WAKE)
    }
    /// 描述符关闭时内核自动注销。
    pub fn remove(&mut self, _token: u32) {}

    /// 等到有事件或超时，把就绪的套接字追加到 out。返回 true 表示可能还有没列出的。
    pub fn wait(&mut self, timeout: f64, out: &mut Vec<Ready>) -> bool {
        let n = self.poll(timeout).max(0) as usize; // 出错只可能是被信号打断，当作没有事件
        out.extend(self.events[..n].iter().filter(|e| e.u64 != WAKE).map(|e| {
            let (token, ev) = (e.u64 as u32, e.events as i32);
            let dead = ev & (libc::EPOLLERR | libc::EPOLLHUP) != 0;
            Ready { token, read: dead || ev & (libc::EPOLLIN | libc::EPOLLRDHUP) != 0, write: dead || ev & libc::EPOLLOUT != 0 }
        }));
        n == self.events.len()
    }
    fn poll(&mut self, timeout: f64) -> i32 {
        let (ep, ev, max) = (self.ep.as_raw_fd(), self.events.as_mut_ptr(), self.events.len() as i32);
        let forever = timeout >= 1e9;
        let t = if forever { 0.0 } else { timeout.max(0.0) }; // NaN 也当作 0
        let span = Span(t as i64, ((t - t.floor()) * 1e9) as i64);
        if self.timer.is_none() {
            let p = if forever { std::ptr::null() } else { &raw const span };
            // 安全性：事件数组和时间在调用期间有效，个数与数组一致；不改信号掩码。
            let n = unsafe { libc::syscall(libc::SYS_epoll_pwait2, ep, ev, max, p, std::ptr::null::<u8>(), 8usize) } as i32;
            // 内核太旧时是 ENOSYS，旧版容器的沙箱则是 EPERM。
            if n >= 0 || io::Error::last_os_error().kind() == io::ErrorKind::Interrupted || self.use_timer().is_err() {
                return n;
            }
        }
        if let Some(tm) = self.timer.as_ref().filter(|_| forever || t > 0.0) {
            // 安全性：itimerspec 是纯数据，全零有效；全零表示取消，正好用于不限时的等待。
            unsafe {
                let mut it: libc::itimerspec = std::mem::zeroed();
                it.it_value.tv_sec = span.0 as _;
                it.it_value.tv_nsec = span.1.max(!forever as i64) as _;
                libc::timerfd_settime(tm.as_raw_fd(), 0, &it, std::ptr::null_mut());
            }
        }
        // 安全性：同上。
        unsafe { libc::epoll_wait(ep, ev, max, if forever || t > 0.0 { -1 } else { 0 }) }
    }
    pub fn waker(&self) -> Waker {
        Waker(self.wake.clone())
    }
}

/// 从其他线程唤醒 `Net::wait`。多次唤醒会合并成一次。
#[derive(Clone)]
pub struct Waker(Arc<OwnedFd>);
impl Waker {
    pub fn wake(&self) {
        let one = 1u64;
        // 安全性：写入 8 字节的局部变量。计数满时失败，但那时必有未处理的唤醒。
        unsafe { libc::write(self.0.as_raw_fd(), (&raw const one).cast(), 8) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_ip_header() {
        let mut head = [0; 20];
        let mut b = Buf::default();
        b.datagram(12).copy_from_slice(b"optsPAYLOAD!");
        head[0] = 0x46;
        assert_eq!(body(&head, 32, &mut b), 8);
        assert_eq!(b.datagram(8), b"PAYLOAD!");
        head[0] = 0x45;
        assert_eq!(body(&head, 28, &mut b), 8);
        assert_eq!(b.datagram(8), b"PAYLOAD!");
        for (h, len) in [(0x44, 40), (0x4f, 59), (0x45, 19), (0x40, 0)] {
            head[0] = h;
            assert_eq!(body(&head, len, &mut b), 0);
        }
    }

    /// 不管用不用 GSO，收到的内容和顺序都一样。
    #[test]
    fn each_like_burst() {
        let o = NetOpts::default();
        let any = "127.0.0.1:0".parse().unwrap();
        let (mut a, mut b) = (Udp::bind(any, &o).unwrap(), Udp::bind(any, &o).unwrap());
        let mut rx = Rx::new();
        let data: Vec<u8> = (0..60 * 1000 + 333).map(|i| (i / 1000 * 7 + i % 251) as u8).collect();
        for plain in [0, NEVER, 5] {
            a.plain = plain;
            a.send(b.local().unwrap(), &data, 1000, &mut |f, n, l| panic!("{f:?} {n} {l}"));
            let (n, _) = b.recv(&mut rx).unwrap();
            let got: Vec<u8> = rx.pkts[..n].iter_mut().flat_map(|p| p.buf.datagram(p.len as usize).to_vec()).collect();
            assert!(n == 61 && got == data);
            assert_eq!(a.plain, if plain == 5 { 4 } else { plain });
        }
    }

    /// 在自己的网络命名空间里把回环的 MTU 调小。没有权限时返回 false。只影响本线程。
    fn small_mtu(mtu: i32) -> bool {
        // 安全性：ifreq 是纯数据，全零有效；名字以零结尾；描述符只在这里使用。
        unsafe {
            if libc::unshare(libc::CLONE_NEWNET) != 0 {
                return false;
            }
            let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0);
            let mut r: libc::ifreq = std::mem::zeroed();
            (r.ifr_name[0], r.ifr_name[1]) = (b'l' as _, b'o' as _);
            r.ifr_ifru.ifru_mtu = mtu;
            assert_eq!(libc::ioctl(fd, libc::SIOCSIFMTU as _, &r), 0);
            r.ifr_ifru.ifru_flags = libc::IFF_UP as _;
            assert_eq!(libc::ioctl(fd, libc::SIOCSIFFLAGS as _, &r), 0);
            libc::close(fd);
        }
        true
    }
    #[test]
    fn send_failures() {
        if !small_mtu(1400) {
            return eprintln!("没有权限建立网络命名空间，跳过");
        }
        let o = NetOpts::default();
        let any = "127.0.0.1:0".parse().unwrap();
        let (mut a, mut b) = (Udp::bind(any, &o).unwrap(), Udp::bind(any, &o).unwrap());
        let (to, mut rx) = (b.local().unwrap(), Rx::new());
        let data = vec![1; 20_000];
        let mut go = |a: &mut Udp, to, n: usize, seg| {
            let mut lost = vec![];
            a.send(to, &data[..n], seg, &mut |f, n, l| lost.push((f, n, l)));
            (lost, b.recv(&mut rx).map_or(0, |x| x.0))
        };
        for plain in [0, NEVER] {
            a.plain = plain;
            assert_eq!(go(&mut a, to, 13_720, 1372), (vec![], 10), "正好等于 MTU");
            // 超过 MTU：都不发，也不分片；最后一个够短的照发。不能因此误以为不支持 GSO。
            assert_eq!(go(&mut a, to, 13_730, 1373), (vec![(Fault::Big, 10, 1373)], 0));
            assert_eq!(go(&mut a, to, 1373 * 3 + 100, 1373), (vec![(Fault::Big, 3, 1373)], 1));
            assert_eq!(go(&mut a, to, 1400, 1400), (vec![(Fault::Big, 1, 1400)], 0));
            assert_eq!(go(&mut a, "10.9.9.9:1".parse().unwrap(), 5000, 1000), (vec![(Fault::Unreachable, 5, 1000)], 0));
            assert_eq!(a.plain, plain);
        }
        // 关掉校验和之后内核拒绝 GSO（EINVAL）：这一批改为逐包发，一个不少，并记住一阵子。
        const SO_NO_CHECK: i32 = 11; // libc 的安卓部分没有
        a.plain = 0;
        set(a.sock.as_raw_fd(), libc::SOL_SOCKET, SO_NO_CHECK, 1).unwrap();
        assert_eq!(go(&mut a, to, 10_000, 1000), (vec![], 10));
        assert_eq!(a.plain, RETRY);
        assert_eq!(go(&mut a, to, 10_000, 1000), (vec![], 10));
        assert_eq!(a.plain, RETRY - 1);
    }

    #[test]
    fn options() {
        let any = "127.0.0.1:0".parse().unwrap();
        let o = NetOpts { buffer: 1 << 20, ..Default::default() };
        let u = Udp::bind(any, &o).unwrap();
        assert!(u.sock.recv_buffer_size().unwrap() > 200_000 && u.sock.send_buffer_size().unwrap() > 200_000);
        let (mut v, mut n) = (0i32, 4);
        // 安全性：写入同一个 i32，长度相符。
        unsafe { libc::getsockopt(u.sock.as_raw_fd(), libc::IPPROTO_IP, libc::IP_MTU_DISCOVER, (&raw mut v).cast(), &mut n) };
        assert_eq!(v, libc::IP_PMTUDISC_PROBE);
        assert!(Udp::bind(any, &NetOpts { device: Some("没有这个".into()), ..o.clone() }).is_err());
        match Udp::bind(any, &NetOpts { mark: 77, device: Some("lo".into()), ..o }) {
            Ok(u) => assert_eq!((u.sock.mark().unwrap(), u.sock.device().unwrap().unwrap()), (77, b"lo".to_vec())),
            Err(e) => eprintln!("没有权限，跳过：{e}"),
        }
    }

    /// 对方无声无息地消失之后，连接不会一直占着。
    #[test]
    fn dead_peers_are_dropped() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let s = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        tune(&s);
        assert_eq!(SockRef::from(&s).tcp_user_timeout().unwrap(), Some(std::time::Duration::from_secs(60)));
    }

    /// 比任何合法数据报都长的，长度记为 0，不影响同一批里的其他包。
    #[test]
    fn oversized() {
        let o = NetOpts::default();
        let any = "127.0.0.1:0".parse().unwrap();
        let (mut a, mut b) = (Udp::bind(any, &o).unwrap(), Udp::bind(any, &o).unwrap());
        let mut rx = Rx::new();
        for n in [10, Buf::RX_LEN, Buf::RX_LEN + 1, 9000, 0, 20] {
            a.send(b.local().unwrap(), &vec![5; n], n.max(1), &mut |f, n, l| panic!("{f:?} {n} {l}"));
        }
        let (n, _) = b.recv(&mut rx).unwrap();
        let lens: Vec<usize> = rx.pkts[..n].iter().map(|p| p.len as usize).collect();
        assert_eq!(lens, [10, Buf::RX_LEN, 0, 0, 0, 20]);
        assert_eq!(b.recv(&mut rx).unwrap_err().kind(), io::ErrorKind::WouldBlock);
    }

    #[test]
    fn addresses() {
        for a in ["1.2.3.4:5678", "[2001:db8::1]:65535", "[fe80::1%7]:1"] {
            let a: SocketAddr = a.parse().unwrap();
            let (n, len) = to_name(a);
            assert_eq!(from_name(&n), a);
            assert_eq!(SockRefName(&n, len).as_std(), a);
        }
        assert_eq!(from_name(&empty_name()), "0.0.0.0:0".parse().unwrap());
    }
    /// 借 socket2 的转换核对字节布局。
    struct SockRefName<'a>(&'a Name, libc::socklen_t);
    impl SockRefName<'_> {
        fn as_std(&self) -> SocketAddr {
            // 安全性：Name 比 sockaddr_storage 短，只复制它自己的字节。
            let (_, s) = unsafe {
                socket2::SockAddr::try_init(|p, len| {
                    std::ptr::copy_nonoverlapping((&raw const *self.0).cast::<u8>(), p.cast(), size_of::<Name>());
                    *len = self.1 as _;
                    Ok(())
                })
                .unwrap()
            };
            s.as_socket().unwrap()
        }
    }

    /// 没有 epoll_pwait2 的系统上改用 timerfd：精度相同，不限时的等待不会被旧的定时器吵醒。
    #[test]
    fn timer_fallback() {
        let mut p = Poller::new().unwrap();
        p.use_timer().unwrap();
        let mut best = f64::MAX;
        for _ in 0..50 {
            let t = wwg_base::now();
            p.poll(0.0007);
            let d = wwg_base::now() - t;
            assert!(d >= 0.00069, "提早 {d}");
            best = best.min(d);
        }
        assert!(best < 0.0009, "{best}");
        assert_eq!(p.poll(0.0), 0);
        let w = p.waker();
        let t = wwg_base::now();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(30));
            w.wake();
        });
        assert_eq!(p.poll(f64::INFINITY), 1);
        assert!(wwg_base::now() - t > 0.029);
    }
}
