//! macOS 与 iOS：逐包 recvmsg/sendto，kqueue。
//! sendmsg_x、recvmsg_x 是未公开接口，这里没有用。
use super::*;
use crate::{BATCH, NetOpts, Pkt};
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use std::io;
use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::Arc;
use wwg_base::{Buf, Watch};

pub struct Udp {
    sock: Socket,
}

/// 发到另一端的包不能再进隧道，所以网卡绑不上时要报错，不能悄悄继续。没有 fwmark。
pub fn tag(s: SockRef<'_>, v6: bool, o: &NetOpts) -> io::Result<()> {
    let Some(d) = &o.device else { return Ok(()) };
    let name = std::ffi::CString::new(d.as_str())?;
    // 安全性：name 是以零结尾的字符串，在调用期间有效。
    let Some(i) = NonZeroU32::new(unsafe { libc::if_nametoindex(name.as_ptr()) }) else {
        return Err(io::Error::last_os_error());
    };
    if v6 { s.bind_device_by_index_v6(Some(i)) } else { s.bind_device_by_index_v4(Some(i)) }
}

/// 都是优化，不支持时照常使用。
pub fn tune(s: &TcpStream) {
    // netinet/tcp.h；libc 里还没有
    const TCP_NOTSENT_LOWAT: i32 = 0x201;
    const TCP_RXT_CONNDROPTIME: i32 = 0x80;
    let _ = s.set_nodelay(true);
    let _ = set(s.as_raw_fd(), libc::IPPROTO_TCP, TCP_NOTSENT_LOWAT, crate::stream::UNSENT);
    let _ = set(s.as_raw_fd(), libc::IPPROTO_TCP, TCP_RXT_CONNDROPTIME, crate::stream::DEAD);
}

impl Udp {
    pub fn bind(at: SocketAddr, o: &NetOpts) -> io::Result<Udp> {
        let v6 = at.is_ipv6();
        let sock = Socket::new(Domain::for_address(at), Type::DGRAM, Some(Protocol::UDP))?;
        sock.set_nonblocking(true)?;
        tag(SockRef::from(&sock), v6, o)?;
        let fd = sock.as_raw_fd();
        if v6 {
            sock.set_only_v6(true)?;
            set(fd, libc::IPPROTO_IPV6, libc::IPV6_DONTFRAG, 1)?;
        } else {
            let _ = set(fd, libc::IPPROTO_IP, libc::IP_DONTFRAG, 1); // macOS 11 起才有
        }
        // 超过系统上限（kern.ipc.maxsockbuf）时会失败，逐次减半。
        for opt in [libc::SO_RCVBUF, libc::SO_SNDBUF] {
            let mut size = o.buffer.min(1 << 30) as i32;
            while size >= 1 << 17 && set(fd, libc::SOL_SOCKET, opt, size).is_err() {
                size /= 2;
            }
        }
        sock.bind(&at.into())?;
        Ok(Udp { sock })
    }
    pub fn raw(_v6: bool, _proto: u8, _o: &NetOpts) -> io::Result<Udp> {
        Err(io::ErrorKind::Unsupported.into())
    }
    pub fn local(&self) -> Option<SocketAddr> {
        self.sock.local_addr().ok()?.as_socket()
    }

    /// 取一批，返回（个数，是否已读空）。被截断的（比任何合法数据报都长）长度记为 0。
    pub fn recv(&mut self, rx: &mut Rx) -> io::Result<(usize, bool)> {
        let mut n = 0;
        while n < BATCH {
            let p = &mut rx.pkts[n];
            let mut name = empty_name();
            let mut iov = libc::iovec { iov_base: p.buf.rx().cast(), iov_len: Buf::RX_LEN };
            // 安全性：msghdr 是纯数据，全零有效；各指针指向的对象在调用期间有效，长度与之相符。
            let (len, whole) = unsafe {
                let mut m: libc::msghdr = std::mem::zeroed();
                m.msg_name = (&raw mut name).cast();
                m.msg_namelen = NAME;
                m.msg_iov = &mut iov;
                m.msg_iovlen = 1;
                (libc::recvmsg(self.sock.as_raw_fd(), &mut m, libc::MSG_DONTWAIT), m.msg_flags & libc::MSG_TRUNC == 0)
            };
            if len < 0 {
                // 已取到的先交出去；错误若还在，下次会再报告。
                return if n > 0 { Ok((n, true)) } else { Err(io::Error::last_os_error()) };
            }
            p.len = if whole { len as u16 } else { 0 };
            p.from = from_name(&name);
            n += 1;
        }
        Ok((n, false))
    }

    /// 发出 data，每 seg 字节一个数据报，末段可以更短。失败的以（原因，个数，长度）报给 lost。
    pub fn send(&mut self, to: SocketAddr, data: &[u8], seg: usize, lost: &mut impl FnMut(Fault, usize, usize)) {
        let (name, len) = to_name(to);
        for (i, d) in data.chunks(seg).enumerate() {
            // 安全性：地址和数据在调用期间有效，长度与之相符。
            if unsafe { libc::sendto(self.sock.as_raw_fd(), d.as_ptr().cast(), d.len(), 0, (&raw const name).cast(), len) } >= 0 {
                continue;
            }
            match fault(&io::Error::last_os_error()) {
                // 队列满或不可达时，同一目的地的其余包也一样。
                f @ (Fault::Full | Fault::Unreachable) => return lost(f, data.len().div_ceil(seg) - i, seg),
                f => lost(f, 1, d.len()),
            }
        }
    }
}

pub struct Rx {
    pub pkts: Vec<Pkt>,
}
impl Rx {
    pub fn new() -> Rx {
        Rx { pkts: (0..BATCH).map(|_| Pkt::default()).collect() }
    }
    /// 每次收包都重新取写入位置，不必记。
    pub fn give(&mut self, _n: usize) {}
}

pub struct Poller {
    kq: Arc<OwnedFd>,
    events: Vec<libc::kevent>,
}
const WAKE: usize = usize::MAX;

fn change(ident: usize, filter: i16, flags: u16, fflags: u32, token: usize) -> libc::kevent {
    libc::kevent { ident, filter, flags, fflags, data: 0, udata: token as *mut libc::c_void }
}
fn apply(kq: RawFd, c: &[libc::kevent]) -> io::Result<()> {
    // 安全性：数组在调用期间有效，个数与之一致；不取事件。
    match unsafe { libc::kevent(kq, c.as_ptr(), c.len() as i32, std::ptr::null_mut(), 0, std::ptr::null()) } {
        -1 => Err(io::Error::last_os_error()),
        _ => Ok(()),
    }
}

impl Poller {
    pub fn new() -> io::Result<Poller> {
        // 安全性：不带参数的系统调用；返回的描述符没有别人持有。
        let kq = unsafe {
            let fd = libc::kqueue();
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            OwnedFd::from_raw_fd(fd)
        };
        set_cloexec(kq.as_raw_fd());
        apply(kq.as_raw_fd(), &[change(0, libc::EVFILT_USER, libc::EV_ADD | libc::EV_CLEAR, 0, WAKE)])?;
        Ok(Poller { kq: Arc::new(kq), events: vec![change(0, 0, 0, 0, 0); 256] })
    }
    pub fn add(&mut self, s: Source<'_>, token: u32) -> io::Result<()> {
        let kq = self.kq.as_raw_fd();
        let read = |fd: RawFd, flags| change(fd as usize, libc::EVFILT_READ, libc::EV_ADD | flags, 0, token as usize);
        match s {
            Source::Udp(u) => apply(kq, &[read(u.sock.as_raw_fd(), 0)]),
            Source::Listen(l) => apply(kq, &[read(l.as_raw_fd(), libc::EV_CLEAR)]),
            Source::Stream(s) => {
                let fd = s.as_raw_fd();
                let write = change(fd as usize, libc::EVFILT_WRITE, libc::EV_ADD | libc::EV_CLEAR, 0, token as usize);
                apply(kq, &[read(fd, libc::EV_CLEAR), write])
            }
        }
    }
    pub fn watch(&mut self, w: Watch) -> io::Result<()> {
        apply(self.kq.as_raw_fd(), &[change(w as usize, libc::EVFILT_READ, libc::EV_ADD, 0, WAKE)])
    }
    /// 描述符关闭时内核自动注销。
    pub fn remove(&mut self, _token: u32) {}

    /// 等到有事件或超时，把就绪的套接字追加到 out。返回 true 表示可能还有没列出的。
    pub fn wait(&mut self, timeout: f64, out: &mut Vec<Ready>) -> bool {
        let t = timeout.max(0.0); // NaN 也当作 0
        let span = libc::timespec { tv_sec: t.min(1e9) as _, tv_nsec: ((t - t.floor()) * 1e9) as _ };
        let p = if t >= 1e9 { std::ptr::null() } else { &raw const span };
        // 安全性：事件数组和时间在调用期间有效，个数与数组一致。
        let n = unsafe { libc::kevent(self.kq.as_raw_fd(), std::ptr::null(), 0, self.events.as_mut_ptr(), self.events.len() as i32, p) };
        let n = n.max(0) as usize; // 出错只可能是被信号打断，当作没有事件
        out.extend(self.events[..n].iter().filter(|e| e.udata as usize != WAKE).map(|e| {
            let dead = e.flags & (libc::EV_EOF | libc::EV_ERROR) != 0;
            Ready { token: e.udata as usize as u32, read: dead || e.filter == libc::EVFILT_READ, write: dead || e.filter == libc::EVFILT_WRITE }
        }));
        n == self.events.len()
    }
    pub fn waker(&self) -> Waker {
        Waker(self.kq.clone())
    }
}

fn set_cloexec(fd: RawFd) {
    // 安全性：只传标量。
    unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
}

/// 从其他线程唤醒 `Net::wait`。多次唤醒会合并成一次。
#[derive(Clone)]
pub struct Waker(Arc<OwnedFd>);
impl Waker {
    pub fn wake(&self) {
        let _ = apply(self.0.as_raw_fd(), &[change(0, libc::EVFILT_USER, 0, libc::NOTE_TRIGGER, WAKE)]);
    }
}
