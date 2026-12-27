//! 与平台有关的部分。每个平台的模块提供同一组名字：
//!
//! - `Udp`：一个 UDP（或原始 IP）套接字。`bind`、`raw` 建立；`local` 取本机地址；
//!   `recv(&mut Rx)` 取一批，填好 `rx.pkts[..n]`，返回（n，是否已读空）；`send` 发出一批同目的、等长（末段可短）的数据报。
//! - `Rx`：收包用的 `Pkt` 数组和各平台的描述表。流承载也借用它的 `pkts`；`give(n)` 记下交出了前 n 个，
//!   下次收包前补上被取走的缓冲。
//! - `Poller`：等待。`add` 登记套接字，`watch` 登记虚拟网卡，`remove` 注销，`wait` 等到有事件或超时，`waker` 供其他线程唤醒。
//! - `Waker`：可克隆、可跨线程。
//! - `tag`：给套接字设 fwmark、绑定网卡；`steer`：苹果的系统上按目的地址选网卡，使它不进隧道；`tune`：TCP 选项；`send`：发到流套接字；`fault`：给发送错误分类；
//!   `pending`：非阻塞连接是否正在进行。
//!
//! 就绪通知：UDP 与虚拟网卡是电平触发，没取完下次还会报告；TCP 套接字（含监听）是边沿触发，读写都登记，
//! 收到通知后要一直读写到 WouldBlock。
use std::net::{TcpListener, TcpStream};

#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub use unix::*;

#[cfg(any(target_os = "linux", target_os = "android"))]
#[path = "linux.rs"]
mod imp;
#[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
#[path = "bsd.rs"]
mod imp;
#[cfg(windows)]
#[path = "windows.rs"]
mod imp;
pub use imp::*;

/// 让发往 to 的流走物理网卡。别的系统靠 `tag` 设的标记，不用逐个指定。
#[cfg(not(target_vendor = "apple"))]
pub fn steer(_: socket2::SockRef<'_>, _: std::net::SocketAddr, _: &crate::NetOpts) -> std::io::Result<()> {
    Ok(())
}

/// 等待的对象。
pub enum Source<'a> {
    Udp(&'a Udp),
    Listen(&'a TcpListener),
    Stream(&'a TcpStream),
}

/// 一个就绪的套接字；token 是登记时给的编号。唤醒和虚拟网卡不列出来，只让等待返回。
pub struct Ready {
    pub token: u32,
    pub read: bool,
    pub write: bool,
}

/// 发送失败的种类。
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Fault {
    /// 超过本机网卡的 MTU。
    Big,
    /// 发送缓冲或网卡队列已满。
    Full,
    /// 没有路由，或对方不可达。
    Unreachable,
    /// 内核或网卡不支持这种发送方式。
    Unsupported,
    Other,
}
