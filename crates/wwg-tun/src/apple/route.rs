//! 路由表的系统调用。
use super::plan::Via;
use super::table::{self, ADD, CHANGE, DELADDR, DELETE, Entry, IFINFO, NEWADDR};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use wwg_base::Prefix;

/// 一次读出整张表。
pub fn dump() -> io::Result<Vec<Entry>> {
    let mut mib = [libc::CTL_NET, libc::PF_ROUTE, 0, 0, libc::NET_RT_DUMP, 0];
    // 安全性：第一次只问长度，第二次最多写入 b 的容量，n 是实际写入的长度。
    unsafe {
        loop {
            let mut n = 0;
            if libc::sysctl(mib.as_mut_ptr(), 6, std::ptr::null_mut(), &mut n, std::ptr::null_mut(), 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            // 两次之间可能又多了一些。
            let mut b = vec![0u8; n + n / 4 + 4096];
            n = b.len();
            if libc::sysctl(mib.as_mut_ptr(), 6, b.as_mut_ptr().cast(), &mut n, std::ptr::null_mut(), 0) == 0 {
                return Ok(table::parse(&b[..n]));
            }
            let e = io::Error::last_os_error();
            if e.raw_os_error() != Some(libc::ENOMEM) {
                return Err(e);
            }
        }
    }
}

fn open() -> io::Result<OwnedFd> {
    // 安全性：fd 只由这里持有。
    unsafe {
        let fd = libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, libc::AF_UNSPEC);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
        Ok(OwnedFd::from_raw_fd(fd))
    }
}

/// 用来改路由的套接字。
pub struct Routes(OwnedFd);
impl Routes {
    pub fn open() -> io::Result<Routes> {
        let fd = open()?;
        // 改完立即由 write 返回结果，不必读回执。
        // 安全性：只操作 fd 本身。
        unsafe { libc::shutdown(fd.as_raw_fd(), libc::SHUT_RD) };
        Ok(Routes(fd))
    }
    fn send(&self, op: u8, to: &Prefix, via: &Via, tun: u32, bound: bool) -> io::Result<()> {
        let m = table::message(op, to, via, tun, bound);
        // 安全性：只读取 m 之内。
        let n = unsafe { libc::write(self.0.as_raw_fd(), m.as_ptr().cast(), m.len()) };
        if n < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }
    pub fn add(&self, to: &Prefix, via: &Via, tun: u32, bound: bool) -> io::Result<()> {
        self.send(ADD, to, via, tun, bound)
    }
    /// 本来就没有的不算错误。
    pub fn delete(&self, to: &Prefix, via: &Via, tun: u32, bound: bool) -> io::Result<()> {
        self.send(DELETE, to, via, tun, bound).or_else(|e| if e.raw_os_error() == Some(libc::ESRCH) { Ok(()) } else { Err(e) })
    }
}

/// 本机的地址、网卡状态或路由变了，就调用 f，一直到进程结束。可能多报，调用者自己比较。
pub fn on_change(f: impl Fn() + Send + 'static) -> io::Result<()> {
    let fd = open()?;
    let me = std::process::id();
    std::thread::Builder::new().name("monitor".into()).stack_size(64 << 10).spawn(move || {
        let mut b = [0u8; 4096];
        loop {
            // 安全性：写入范围就是 b。
            let n = unsafe { libc::read(fd.as_raw_fd(), b.as_mut_ptr().cast(), b.len()) };
            let hit = match n {
                0.. => {
                    let (kind, flags, pid) = table::kind(&b[..n as usize]);
                    match kind {
                        NEWADDR | DELADDR | IFINFO => true,
                        ADD | DELETE | CHANGE => pid != me && table::matters(flags),
                        _ => false,
                    }
                }
                // 通知太多，丢了一些。
                _ if io::Error::last_os_error().raw_os_error() == Some(libc::ENOBUFS) => true,
                _ if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted => false,
                _ => return,
            };
            if hit {
                f();
            }
        }
    })?;
    Ok(())
}
