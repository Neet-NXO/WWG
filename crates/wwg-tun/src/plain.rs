//! 不支持大包的三层网卡：每次系统调用读写一个 IP 包，前面可能有 4 字节的地址族（苹果的 utun）。
use crate::offload::{Cut, MAX, split};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use wwg_base::{Buf, Watch};

pub struct Plain {
    fd: OwnedFd,
    /// 包前面附加头的长度，0 或 4。
    head: usize,
}

impl Plain {
    /// 接管 fd，并设为非阻塞。失败时不接管。
    pub fn from_fd(fd: RawFd) -> io::Result<Plain> {
        let head = if cfg!(target_vendor = "apple") { 4 } else { 0 };
        // 安全性：fcntl 只操作 fd 本身，无效的 fd 会返回错误；确认有效之后才接管。
        let fd = unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFL);
            if flags < 0 || libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
                return Err(io::Error::last_os_error());
            }
            OwnedFd::from_raw_fd(fd)
        };
        Ok(Plain { fd, head })
    }
    pub fn watch(&self) -> Watch {
        self.fd.as_raw_fd()
    }
    pub fn read<T: Copy>(&mut self, route: impl FnOnce(&mut [u8]) -> Option<(T, usize)>, mut out: impl FnMut(T, Buf)) -> io::Result<bool> {
        let mut b = Buf::default();
        // 附加头正好落在包的前面，随后被长度前缀覆盖，包不用再复制。
        let Some(n) = read_fd(self.fd.as_raw_fd(), &mut b.datagram(8 + MAX)[8 - self.head..])? else { return Ok(false) };
        let Some(n) = n.checked_sub(self.head).filter(|&n| n > 0) else { return Ok(true) };
        let p = &mut b.datagram(8 + n)[8..];
        match route(p) {
            Some((t, limit)) if n > limit => split(p, false, Cut::Whole, limit, |b| out(t, b)),
            Some((t, _)) => out(t, b.into_symbol(n)),
            None => {}
        }
        Ok(true)
    }
    pub fn write(&mut self, p: &[u8]) {
        let family = if p.first().is_some_and(|b| b >> 4 == 6) { libc::AF_INET6 } else { libc::AF_INET };
        write_fd(self.fd.as_raw_fd(), &(family as u32).to_be_bytes()[..self.head], p);
    }
    pub fn flush(&mut self) {}
}

/// 读一次；没有内容时返回 None。
pub fn read_fd(fd: RawFd, buf: &mut [u8]) -> io::Result<Option<usize>> {
    loop {
        // 安全性：写入范围就是 buf。
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n > 0 {
            return Ok(Some(n as usize));
        }
        // 读到 0 字节说明网卡已被系统关闭。当成空包的话，上层会一直读下去。
        let e = if n == 0 { io::ErrorKind::UnexpectedEof.into() } else { io::Error::last_os_error() };
        match e.kind() {
            io::ErrorKind::WouldBlock => return Ok(None),
            io::ErrorKind::Interrupted => {}
            _ => return Err(e),
        }
    }
}

/// 写一个包。写不进去就等于丢包，由上层协议重传，因此不报告错误。
pub fn write_fd(fd: RawFd, head: &[u8], p: &[u8]) {
    let v = [head, p].map(|x| libc::iovec { iov_base: x.as_ptr().cast_mut().cast(), iov_len: x.len() });
    // 安全性：两段都指向调用期间有效的切片，writev 只读取它们。
    unsafe { libc::writev(fd, v.as_ptr(), 2) };
}

/// fd 对应的网卡名，查不到时为空。
pub fn name(fd: RawFd) -> String {
    let mut b = [0u8; 64];
    // 安全性：两个调用都只写入 b 之内；TUNGETIFF 写一个 ifreq（40 字节），名字在最前面。
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let ok = unsafe { libc::ioctl(fd, libc::TUNGETIFF as _, b.as_mut_ptr()) } == 0;
    #[cfg(target_vendor = "apple")]
    let ok = unsafe {
        // SYSPROTO_CONTROL = 2，UTUN_OPT_IFNAME = 2
        let mut n = b.len() as libc::socklen_t;
        libc::getsockopt(fd, 2, 2, b.as_mut_ptr().cast(), &mut n)
    } == 0;
    let end = b.iter().position(|&c| c == 0).unwrap_or(0);
    if ok { String::from_utf8_lossy(&b[..end]).into() } else { String::new() }
}
