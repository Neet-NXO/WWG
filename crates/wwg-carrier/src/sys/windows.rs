//! Windows：尚未实现，`Poller::new` 返回 Unsupported，因此 `Net::new` 会失败，其余函数不会被调用。
//!
//! 要实现的内容，名字和签名与下面一致（约定见 `mod.rs`）：
//!
//! - `Udp`：收发都走 RIO，两者不能在同一个套接字上与普通收发混用，也不能设为非阻塞。
//!   `bind` 用 `WSA_FLAG_REGISTERED_IO` 建套接字，设 `IP_DONTFRAGMENT`、关掉 `SIO_UDP_CONNRESET`；
//!   端口被占用时返回 `AddrInUse` 或 `PermissionDenied`，上层会换一个再试。
//!   `recv` 从接收完成队列取一批，复制到 `rx.pkts[i].buf.datagram(n)`，再把接收请求补回去；
//!   长于 `Buf::RX_LEN` 的长度记 0；没有时返回 `WouldBlock`。
//!   `send` 先把 data 复制到已注册的发送区再提交（调用返回后 data 就会被改写）；RIO 发送时用
//!   `UDP_SEND_MSG_SIZE` 切分，每次最多 44 段；发送区满时报 `Fault::Full`。
//! - `Poller`：所有 RIO 完成队列共用一个事件对象（`RIO_EVENT_COMPLETION`，每轮取空后重新 `RIONotify`）；
//!   TCP 用 `WSAEventSelect` 共用另一个事件对象，再逐个 `WSAEnumNetworkEvents`，所以 `add` 要自己记下套接字，
//!   `remove` 时去掉；`watch` 与唤醒各是一个事件对象。这样 `WaitForMultipleObjects` 的 64 个上限够用。
//!   等待精度靠高精度可等待定时器（`CREATE_WAITABLE_TIMER_HIGH_RESOLUTION`）。
//! - `WSAEventSelect` 的 `FD_READ`、`FD_WRITE` 本来就是边沿式的，与 `stream.rs` 的用法相符。
use super::*;
use crate::{BATCH, NetOpts, Pkt};
use socket2::SockRef;
use std::io::{self, IoSlice};
use std::net::SocketAddr;
use wwg_base::Watch;

fn unsupported<T>() -> io::Result<T> {
    Err(io::ErrorKind::Unsupported.into())
}

pub struct Udp;
impl Udp {
    pub fn bind(_at: SocketAddr, _o: &NetOpts) -> io::Result<Udp> {
        unsupported()
    }
    pub fn raw(_v6: bool, _proto: u8, _o: &NetOpts) -> io::Result<Udp> {
        unsupported()
    }
    pub fn local(&self) -> Option<SocketAddr> {
        None
    }
    pub fn recv(&mut self, _rx: &mut Rx) -> io::Result<(usize, bool)> {
        unsupported()
    }
    pub fn send(&mut self, _to: SocketAddr, data: &[u8], seg: usize, lost: &mut impl FnMut(Fault, usize, usize)) {
        lost(Fault::Unsupported, data.len().div_ceil(seg), seg);
    }
}

pub struct Rx {
    pub pkts: Vec<Pkt>,
}
impl Rx {
    pub fn new() -> Rx {
        Rx { pkts: (0..BATCH).map(|_| Pkt::default()).collect() }
    }
    pub fn give(&mut self, _n: usize) {}
}

pub struct Poller;
impl Poller {
    pub fn new() -> io::Result<Poller> {
        unsupported()
    }
    pub fn add(&mut self, _s: Source<'_>, _token: u32) -> io::Result<()> {
        unsupported()
    }
    pub fn watch(&mut self, _w: Watch) -> io::Result<()> {
        unsupported()
    }
    pub fn remove(&mut self, _token: u32) {}
    pub fn wait(&mut self, _timeout: f64, _out: &mut Vec<Ready>) -> bool {
        false
    }
    pub fn waker(&self) -> Waker {
        Waker
    }
}

/// 从其他线程唤醒 `Net::wait`。
#[derive(Clone)]
pub struct Waker;
impl Waker {
    pub fn wake(&self) {}
}

/// 绑定网卡要用 `IP_UNICAST_IF`、`IPV6_UNICAST_IF`。没有 fwmark。
pub fn tag(_s: SockRef<'_>, _v6: bool, _o: &NetOpts) -> io::Result<()> {
    Ok(())
}
pub fn tune(s: &TcpStream) {
    let _ = s.set_nodelay(true);
}
pub fn send(s: &TcpStream, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
    SockRef::from(s).send_vectored(bufs)
}
pub fn pending(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::WouldBlock
}
