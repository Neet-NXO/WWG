//! macOS 与 iOS：逐包 recvmsg/sendto，kqueue。
//! sendmsg_x、recvmsg_x 是未公开接口，这里没有用。
use super::*;
use crate::{BATCH, NetOpts, Pkt};
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::{Arc, Mutex, PoisonError};
use wwg_base::{Buf, Prefix, Watch};

pub struct Udp {
    sock: Socket,
    paths: Paths,
}

/// 去往各处应当走哪张物理网卡。隧道可能盖住对端的地址（全局出口，或者对端就在它宣告的网段里），照系统的路由表走，
/// 承载就会绕回隧道；苹果的系统没有 fwmark，所以逐个指定网卡。没有设过时听系统的。
#[derive(Clone, Default, Debug)]
pub struct Paths(Arc<Mutex<Option<Routes>>>);
#[derive(Debug)]
struct Routes {
    /// 从长到短。
    list: Vec<(Prefix, u32)>,
    /// 查过的，免得每批都从头找一遍。
    seen: HashMap<IpAddr, Option<u32>>,
}
/// 最多记住这么多个目的地址。
const SEEN: usize = 1024;

impl Paths {
    /// 换一份。网段相同的，排在前面的优先。编号为 0 的听系统的。
    pub fn set(&self, mut list: Vec<(Prefix, u32)>) {
        list.sort_by_key(|x| std::cmp::Reverse(x.0.len));
        let mut old = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if old.as_ref().is_none_or(|o| o.list != list) {
            *old = Some(Routes { list, seen: HashMap::new() });
        }
    }
    /// 去往 to 的网卡编号；None 表示听系统的。没有物理网卡能到时报不可达，不能落进隧道。
    fn device(&self, to: SocketAddr) -> io::Result<Option<NonZeroU32>> {
        let ip = to.ip();
        // 链路本地的地址自己带着网卡编号。
        if ip.is_loopback() || matches!(to, SocketAddr::V6(a) if a.scope_id() != 0) {
            return Ok(None);
        }
        let mut routes = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(r) = routes.as_mut() else { return Ok(None) };
        if r.seen.len() >= SEEN {
            r.seen.clear();
        }
        let list = &r.list;
        let found = *r.seen.entry(ip).or_insert_with(|| list.iter().find(|x| x.0.contains(ip)).map(|x| x.1));
        found.map(NonZeroU32::new).ok_or_else(|| io::Error::from_raw_os_error(libc::ENETUNREACH))
    }
}
/// 让发往 to 的流（或者只用来查来源地址的套接字）走物理网卡。
pub fn steer(s: SockRef<'_>, to: SocketAddr, o: &NetOpts) -> io::Result<()> {
    let Some(i) = o.paths.device(to)? else { return Ok(()) };
    if to.is_ipv6() { s.bind_device_by_index_v6(Some(i)) } else { s.bind_device_by_index_v4(Some(i)) }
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
        Ok(Udp { sock, paths: o.paths.clone() })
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
        let (mut name, len) = to_name(to);
        let Ok(dev) = self.paths.device(to) else { return lost(Fault::Unreachable, data.len().div_ceil(seg), seg) };
        let mut info = dev.map(|i| Info::new(to.is_ipv6(), i.get()));
        for (i, d) in data.chunks(seg).enumerate() {
            let mut iov = libc::iovec { iov_base: d.as_ptr().cast_mut().cast(), iov_len: d.len() };
            // 安全性：msghdr 是纯数据，全零有效；地址、数据和附加信息在调用期间有效，长度与之相符，内核只读取它们。
            let sent = unsafe {
                let mut m: libc::msghdr = std::mem::zeroed();
                m.msg_name = (&raw mut name).cast();
                m.msg_namelen = len;
                m.msg_iov = &mut iov;
                m.msg_iovlen = 1;
                if let Some(x) = &mut info {
                    m.msg_control = (&raw mut x.data).cast();
                    m.msg_controllen = x.len;
                }
                libc::sendmsg(self.sock.as_raw_fd(), &m, 0)
            };
            if sent >= 0 {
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

/// 随包指定出口网卡的附加信息。来源地址留空，由系统按那张网卡选。
struct Info {
    data: [u64; 6], // 对齐到 8 字节
    len: u32,
}
impl Info {
    fn new(v6: bool, dev: u32) -> Info {
        let mut x = Info { data: [0; 6], len: 0 };
        // 安全性：data 有 48 字节，够放两种信息和它们的头；对齐也满足。
        unsafe {
            let size = if v6 { size_of::<libc::in6_pktinfo>() } else { size_of::<libc::in_pktinfo>() } as u32;
            x.len = libc::CMSG_SPACE(size);
            debug_assert!(x.len as usize <= size_of_val(&x.data));
            let h = (&raw mut x.data).cast::<libc::cmsghdr>();
            (*h).cmsg_len = libc::CMSG_LEN(size);
            ((*h).cmsg_level, (*h).cmsg_type) = if v6 { (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO) } else { (libc::IPPROTO_IP, libc::IP_PKTINFO) };
            let at = libc::CMSG_DATA(h);
            if v6 {
                let mut i: libc::in6_pktinfo = std::mem::zeroed();
                i.ipi6_ifindex = dev;
                at.cast::<libc::in6_pktinfo>().write_unaligned(i);
            } else {
                let mut i: libc::in_pktinfo = std::mem::zeroed();
                i.ipi_ifindex = dev;
                at.cast::<libc::in_pktinfo>().write_unaligned(i);
            }
        }
        x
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

/// 严格的定时事件，到时就叫醒。普通的休息和等待，系统为了省电会推迟：想歇 0.5 毫秒，实测三四毫秒才醒，每个包都因此多等。
/// 调整线程或进程的优先级都没有用。
fn alarm(secs: f64) -> libc::kevent {
    let c = change(0, libc::EVFILT_TIMER, libc::EV_ADD | libc::EV_ONESHOT, libc::NOTE_NSECONDS | libc::NOTE_CRITICAL, WAKE);
    libc::kevent { data: (secs * 1e9) as _, ..c }
}
fn timespec(secs: f64) -> libc::timespec {
    libc::timespec { tv_sec: secs.min(1e9) as _, tv_nsec: ((secs - secs.floor()) * 1e9) as _ }
}
/// 歇一小会儿，准时醒来。
pub fn nap(secs: f64) {
    thread_local!(static KQ: Option<OwnedFd> = {
        // 安全性：不带参数的系统调用；返回的描述符没有别人持有。
        let fd = unsafe { libc::kqueue() };
        (fd >= 0).then(|| {
            set_cloexec(fd);
            // 安全性：同上。
            unsafe { OwnedFd::from_raw_fd(fd) }
        })
    });
    let c = alarm(secs);
    let (mut out, most) = (c, timespec(secs + 0.05));
    let done = KQ.with(|kq| {
        let Some(kq) = kq else { return false };
        // 安全性：各指针在调用期间有效，个数都是一。
        unsafe { libc::kevent(kq.as_raw_fd(), &c, 1, &mut out, 1, &most) == 1 }
    });
    if !done {
        std::thread::sleep(std::time::Duration::from_secs_f64(secs));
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
        // 只有忙的时候才等得这么短，要准时；久的让系统合并，省电。先来了别的事件时它留在里面，最多多醒一次。
        let short = t > 1e-5 && t < 0.02;
        let strict = [alarm(t)];
        let list = if short { &strict[..] } else { &[] };
        // 有定时事件时，普通的时限只防万一，要晚一些：两个一起到的话，没取走的那个会让下一次等待马上返回。
        let span = timespec(if short { t + 0.05 } else { t });
        let p = if t >= 1e9 { std::ptr::null() } else { &raw const span };
        // 安全性：各数组和时间在调用期间有效，个数与数组一致。
        let n = unsafe { libc::kevent(self.kq.as_raw_fd(), list.as_ptr(), list.len() as i32, self.events.as_mut_ptr(), self.events.len() as i32, p) };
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wakes_on_time() {
        let mut p = Poller::new().unwrap();
        let half = |f: &mut dyn FnMut()| {
            let mut v: Vec<f64> = (0..100)
                .map(|_| {
                    let t = std::time::Instant::now();
                    f();
                    t.elapsed().as_secs_f64() * 1e3
                })
                .collect();
            v.sort_by(f64::total_cmp);
            v[50]
        };
        let (rest, wait) = (half(&mut || nap(0.0005)), half(&mut || _ = p.wait(0.002, &mut vec![])));
        println!("歇 0.5 毫秒，实际 {rest:.2}；等 2 毫秒，实际 {wait:.2}");
        assert!((0.4..1.5).contains(&rest) && (1.9..3.5).contains(&wait));
    }
    #[test]
    fn longest_match_and_no_way_out() {
        let p = Paths::default();
        let at = |s: &str| SocketAddr::new(s.parse().unwrap(), 9);
        let dev = |s: &str| p.device(at(s)).map(|d| d.map_or(0, NonZeroU32::get)).map_err(|e| e.raw_os_error().unwrap());
        assert_eq!(dev("192.0.2.1"), Ok(0)); // 没有设过，听系统的
        let net = |s: &str| s.parse::<Prefix>().unwrap();
        p.set(vec![(net("0.0.0.0/0"), 4), (net("192.168.7.0/24"), 9), (net("192.168.0.0/16"), 5), (net("192.168.7.1"), 0)]);
        assert_eq!((dev("192.0.2.1"), dev("192.168.7.3"), dev("192.168.8.3"), dev("192.168.7.1")), (Ok(4), Ok(9), Ok(5), Ok(0)));
        assert_eq!((dev("2001:db8::1"), dev("127.0.0.1"), dev("::1")), (Err(libc::ENETUNREACH), Ok(0), Ok(0)));
        p.set(vec![]);
        assert_eq!(dev("192.0.2.1"), Err(libc::ENETUNREACH)); // 记住的要跟着换掉
    }
}
