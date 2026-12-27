//! 承载：UDP、原始 IP、TCP、TLS 的批量收发和事件等待。只搬运不透明的数据报，不知道会话和路径。
//!
//! 单线程使用，每轮的顺序：
//!
//! ```text
//! net.wait(到下一件事的秒数)
//! while let Some(e) = net.event() { … }   先处理事件：新接受的流先有 Accepted，再有数据
//! while let Some(b) = net.recv() { … }    先拿到一批，再取时间
//! net.tx.slot(…) …; net.tx.flush()        发送；不调用 flush 就可能一直不发
//! ```
#![cfg_attr(windows, allow(dead_code))] // Windows 部分写好之后去掉
mod fifo;
mod keys;
mod net;
pub mod portmap;
mod stream;
mod sys;
mod tls;
mod tx;

pub use net::Net;
pub use sys::Waker;
#[cfg(target_vendor = "apple")]
pub use sys::nap;
pub use tls::{date, pem, self_signed, server as tls_server};
pub use tx::{TooBig, Tx, TxStats};

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use wwg_base::Buf;

/// 套接字编号。关闭后不会很快重复，用旧编号调用任何函数都无害。
pub type SockId = u32;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Kind {
    Udp,
    /// 直接放在 IP 里，没有 UDP 头。
    Raw,
    Tcp,
    Tls,
}

/// 一次最多取这么多个包。
const BATCH: usize = 64;
/// 流承载上数据报的长度范围：至少有掩码头和标签；最长不超过包缓冲。
const MIN_LEN: usize = 24;
const MAX_LEN: usize = Buf::RX_LEN;

/// 收到的一个数据报：`buf.datagram(len as usize)`。长度可以是 0 到 `Buf::RX_LEN` 的任何值。
/// 取走 buf 时用 `std::mem::take`，下次收包前会补上新的。
#[derive(Debug)]
pub struct Pkt {
    pub from: SocketAddr,
    pub len: u16,
    pub buf: Buf,
}
impl Default for Pkt {
    fn default() -> Self {
        Pkt { from: (Ipv4Addr::UNSPECIFIED, 0).into(), len: 0, buf: Buf::default() }
    }
}

/// 同一个套接字上的一批。
#[derive(Debug)]
pub struct Batch<'a> {
    pub sock: SockId,
    pub pkts: &'a mut [Pkt],
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NetEvent {
    /// 有人连进来，并证明了自己持有流密钥。在 `admit` 或 `confirm` 之前不会向它发送任何字节。
    Accepted { sock: SockId, listener: SockId, remote: SocketAddr },
    /// `connect` 成功，从现在起可以发送。
    Connected(SockId),
    /// 套接字已失效，编号随即作废；自己调用 `close` 的没有这个事件。
    Closed(SockId),
}

#[derive(Clone, Debug)]
pub struct NetOpts {
    /// 承载套接字的 fwmark，0 为不设。仅 Linux，需要 CAP_NET_ADMIN。
    pub mark: u32,
    /// 安卓上没有权限设 fwmark，要请系统的 VPN 服务让套接字绕开隧道（`VpnService.protect`）：参数是描述符，
    /// 返回是否办到，办不到时这个套接字建立失败。仅 Linux 和安卓。
    pub protect: Option<fn(i32) -> bool>,
    /// 只经这块网卡收发。
    pub device: Option<String>,
    /// 每个 UDP 套接字的收、发缓冲上限，字节。
    pub buffer: usize,
    /// TLS 监听用的证书链与私钥（PEM 文件，可以是同一个）。没有时临时生成一张自签名的，每次都不同，
    /// 只适合测试；长期运行的应当把 `self_signed` 的结果存下来，在这里给出。
    pub cert: Option<(PathBuf, PathBuf)>,
    /// TLS 连接时按公共根证书严格校验对方。默认不校验：安全性由内层会话保证。
    pub verify: bool,
    /// 去往各处走哪张物理网卡，见 [`Net::set_paths`]。
    #[cfg(target_vendor = "apple")]
    pub paths: sys::Paths,
}
impl Default for NetOpts {
    fn default() -> Self {
        let buffer = if wwg_base::SMALL { 4 << 20 } else { 16 << 20 };
        NetOpts {
            mark: 0,
            protect: None,
            device: None,
            buffer,
            cert: None,
            verify: false,
            #[cfg(target_vendor = "apple")]
            paths: Default::default(),
        }
    }
}
