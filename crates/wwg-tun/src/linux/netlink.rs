//! 最小的 netlink 客户端：发一条请求，等内核确认。
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
/// 分配给本程序的来源编号，写在路由和规则里，据此认出上次崩溃留下的。
pub const PROTO: u8 = 87;

/// 一条请求：netlink 头（发送时填）、固定部分、属性。
pub struct Msg {
    kind: u16,
    flags: u16,
    buf: Vec<u8>,
}
impl Msg {
    pub fn new(kind: u16, flags: i32, head: &[u8]) -> Msg {
        Msg { kind, flags: flags as u16, buf: [&[0; 16], head].concat() }
    }
    pub fn attr(mut self, kind: u16, data: &[u8]) -> Msg {
        self.buf.extend_from_slice(&(data.len() as u16 + 4).to_ne_bytes());
        self.buf.extend_from_slice(&kind.to_ne_bytes());
        self.buf.extend_from_slice(data);
        self.buf.resize(self.buf.len().next_multiple_of(4), 0);
        self
    }
    pub fn u32(self, kind: u16, v: u32) -> Msg {
        self.attr(kind, &v.to_ne_bytes())
    }
}

fn u16_at(b: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(b.get(i..i + 2)?.try_into().ok()?))
}
pub fn u32_at(b: &[u8], i: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(b.get(i..i + 4)?.try_into().ok()?))
}
/// 在一串属性里找出 kind。
pub fn find(mut b: &[u8], kind: u16) -> Option<&[u8]> {
    loop {
        let n = u16_at(b, 0)? as usize;
        let v = b.get(4..n)?;
        if u16_at(b, 2)? & 0x3fff == kind {
            return Some(v);
        }
        b = b.get(n.next_multiple_of(4)..)?;
    }
}

pub struct Netlink {
    fd: OwnedFd,
    seq: u32,
}
impl Netlink {
    pub fn new() -> io::Result<Netlink> {
        Netlink::open(libc::NETLINK_ROUTE, 0)
    }
    /// proto：NETLINK_*。groups（RTMGRP_*）不为 0 时接收这些通知，不用来发请求。
    pub fn open(proto: i32, groups: u32) -> io::Result<Netlink> {
        // 安全性：普通的建套接字；返回的 fd 只由这里持有；地址结构全零有效。
        unsafe {
            let fd = libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, proto);
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let fd = OwnedFd::from_raw_fd(fd);
            let mut a: libc::sockaddr_nl = std::mem::zeroed();
            (a.nl_family, a.nl_groups) = (libc::AF_NETLINK as u16, groups);
            if groups != 0 && libc::bind(fd.as_raw_fd(), (&raw const a).cast(), size_of_val(&a) as u32) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Netlink { fd, seq: 0 })
        }
    }
    /// 发送并等待确认。
    pub fn send(&mut self, m: Msg) -> io::Result<()> {
        self.request(m, libc::NLM_F_ACK, |_| {})
    }
    /// 列出全部对象，逐个交给 each（不含 netlink 头）。
    pub fn dump(&mut self, m: Msg, each: impl FnMut(&[u8])) -> io::Result<()> {
        self.request(m, libc::NLM_F_DUMP, each)
    }
    fn request(&mut self, mut m: Msg, flags: i32, mut each: impl FnMut(&[u8])) -> io::Result<()> {
        self.seq += 1;
        let len = m.buf.len() as u32;
        m.buf[..4].copy_from_slice(&len.to_ne_bytes());
        m.buf[4..6].copy_from_slice(&m.kind.to_ne_bytes());
        m.buf[6..8].copy_from_slice(&(m.flags | flags as u16 | libc::NLM_F_REQUEST as u16).to_ne_bytes());
        m.buf[8..12].copy_from_slice(&self.seq.to_ne_bytes());
        // 安全性：长度就是缓冲的长度。
        if unsafe { libc::send(self.fd.as_raw_fd(), m.buf.as_ptr().cast(), m.buf.len(), 0) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buf = vec![0u8; 32 << 10]; // 内核每次最多给 32 KB
        let mut end = None;
        while end.is_none() {
            let want = self.seq;
            self.recv(&mut buf, |seq, kind, body| match kind {
                _ if seq != want || end.is_some() => {}
                NLMSG_DONE => end = Some(0),
                NLMSG_ERROR => end = Some(u32_at(body, 0).unwrap_or(0) as i32),
                _ => each(body),
            })?;
        }
        match end {
            Some(e) if e != 0 => Err(io::Error::from_raw_os_error(-e)),
            _ => Ok(()),
        }
    }
    /// 等一批消息，把序号、类型和内容逐条交给 each。
    pub fn recv(&mut self, buf: &mut [u8], mut each: impl FnMut(u32, u16, &[u8])) -> io::Result<()> {
        let n = loop {
            // 安全性：长度就是缓冲的长度。
            let n = unsafe { libc::recv(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n >= 0 {
                break n as usize;
            }
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(e);
            }
        };
        let mut b = &buf[..n];
        while let (Some(len), Some(kind), Some(seq)) = (u32_at(b, 0), u16_at(b, 4), u32_at(b, 8)) {
            let Some(body) = b.get(16..len as usize) else { break };
            each(seq, kind, body);
            b = b.get((len as usize).next_multiple_of(4)..).unwrap_or(&[]);
        }
        Ok(())
    }

    /// 启用网卡；mtu 为 0 表示不改。
    pub fn link(&mut self, index: u32, mtu: u16, mac: Option<&[u8]>) -> io::Result<()> {
        // ifinfomsg：族、类型、编号、标志、要改的标志
        let up = libc::IFF_UP as u32;
        let mut m = Msg::new(libc::RTM_NEWLINK, 0, &[0, index, up, up].map(u32::to_ne_bytes).concat());
        if mtu > 0 {
            m = m.u32(libc::IFLA_MTU, mtu as u32);
        }
        if let Some(mac) = mac {
            m = m.attr(libc::IFLA_ADDRESS, mac);
        }
        self.send(m)
    }
}
