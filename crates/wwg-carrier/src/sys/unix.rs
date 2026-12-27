//! Linux 与 BSD 共用的部分。
use super::Fault;
use socket2::SockRef;
use std::io::{self, IoSlice};
use std::net::{SocketAddr, SocketAddrV4, SocketAddrV6, TcpStream};
use std::os::fd::RawFd;

/// 够放两种地址。
pub type Name = libc::sockaddr_in6;
pub const NAME: libc::socklen_t = size_of::<Name>() as _;

pub fn empty_name() -> Name {
    // 安全性：纯数据结构，全零有效。
    unsafe { std::mem::zeroed() }
}

pub fn to_name(a: SocketAddr) -> (Name, libc::socklen_t) {
    let mut n = empty_name();
    match a {
        SocketAddr::V4(a) => {
            // 安全性：sockaddr_in 比 sockaddr_in6 小，对齐相同，也是纯数据。
            let p = unsafe { &mut *(&raw mut n).cast::<libc::sockaddr_in>() };
            p.sin_family = libc::AF_INET as _;
            p.sin_port = a.port().to_be();
            p.sin_addr.s_addr = u32::from_ne_bytes(a.ip().octets());
            (n, size_of::<libc::sockaddr_in>() as _)
        }
        SocketAddr::V6(a) => {
            n.sin6_family = libc::AF_INET6 as _;
            n.sin6_port = a.port().to_be();
            n.sin6_addr.s6_addr = a.ip().octets();
            n.sin6_scope_id = a.scope_id();
            (n, NAME)
        }
    }
}

pub fn from_name(n: &Name) -> SocketAddr {
    if n.sin6_family as i32 == libc::AF_INET6 {
        SocketAddrV6::new(n.sin6_addr.s6_addr.into(), u16::from_be(n.sin6_port), 0, n.sin6_scope_id).into()
    } else {
        // 安全性：同 to_name；内核没有填写时是全零，得到 0.0.0.0:0。
        let p = unsafe { &*(&raw const *n).cast::<libc::sockaddr_in>() };
        SocketAddrV4::new(p.sin_addr.s_addr.to_ne_bytes().into(), u16::from_be(p.sin_port)).into()
    }
}

pub fn set(fd: RawFd, level: i32, opt: i32, v: i32) -> io::Result<()> {
    set_bytes(fd, level, opt, &v.to_ne_bytes())
}
pub fn set_bytes(fd: RawFd, level: i32, opt: i32, v: &[u8]) -> io::Result<()> {
    // 安全性：指针和长度描述的是同一段有效的内存。
    match unsafe { libc::setsockopt(fd, level, opt, v.as_ptr().cast(), v.len() as _) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

pub fn fault(e: &io::Error) -> Fault {
    match e.raw_os_error().unwrap_or(0) {
        libc::EMSGSIZE => Fault::Big,
        libc::ENOBUFS | libc::EAGAIN | libc::ENOMEM => Fault::Full,
        libc::ECONNREFUSED | libc::ENETUNREACH | libc::EHOSTUNREACH | libc::ENETDOWN | libc::EHOSTDOWN | libc::EADDRNOTAVAIL | libc::ENXIO => {
            Fault::Unreachable
        }
        libc::EINVAL | libc::EIO | libc::EOPNOTSUPP | libc::ENOPROTOOPT => Fault::Unsupported,
        _ => Fault::Other,
    }
}

/// 发到流套接字。作为库嵌在应用里时进程未必忽略了 SIGPIPE，所以逐次声明不要它。
pub fn send(s: &TcpStream, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const FLAGS: i32 = libc::MSG_NOSIGNAL;
    // socket2 建套接字时已设 SO_NOSIGPIPE，接受的连接从监听套接字继承。
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    const FLAGS: i32 = 0;
    SockRef::from(s).send_vectored_with_flags(bufs, FLAGS)
}

/// 非阻塞连接还在进行。
pub fn pending(e: &io::Error) -> bool {
    e.raw_os_error() == Some(libc::EINPROGRESS)
}
