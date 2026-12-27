//! 虚拟网卡：分段卸载与合并、地址、路由、DNS、转发。
//!
//! 各平台的实现在 `sys`：Linux 支持大包；安卓、苹果只能逐包读写。
#[cfg(unix)]
mod addrs;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod cmd;
pub mod net;
pub mod offload;
#[cfg(unix)]
mod plain;
#[cfg(any(target_os = "android", target_os = "ios", test))]
mod plan;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
use linux as sys;
#[cfg(any(target_os = "macos", all(test, target_os = "linux")))]
mod apple;
#[cfg(target_os = "macos")]
use apple as sys;
#[cfg(any(target_os = "android", target_os = "ios"))]
mod mobile;
#[cfg(any(target_os = "android", target_os = "ios"))]
use mobile as sys;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as sys;

#[cfg(unix)]
pub use addrs::addresses;
pub use net::{Exit, Forward, Host, NetConf};
#[cfg(any(target_os = "android", target_os = "ios"))]
pub use plan::Plan;
use std::io;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub use sys::on_change;
#[cfg(target_os = "macos")]
pub use sys::{clean, paths};
#[cfg(windows)]
pub use windows::addresses;
use wwg_base::{Buf, Watch};

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Mode {
    /// 三层：读写的是 IP 包。
    Tun,
    /// 二层：读写的是以太帧，从目的 MAC 开始。仅 Linux。
    Tap,
}

#[derive(Clone, Debug)]
pub struct Config {
    /// 网卡名，可以用 "wwg%d" 让系统选编号。macOS 只能是 "utun7" 的形式，其他名字都由系统选。
    pub name: String,
    pub mode: Mode,
    /// 576 到 1500，不含以太头。
    pub mtu: u16,
    /// 仅用于 Tap；全零时由系统随机选。
    pub mac: [u8; 6],
}

/// 一张虚拟网卡。丢弃时关闭，网卡随之消失。
pub struct Tun {
    name: String,
    dev: sys::Dev,
}

impl Tun {
    /// 建立网卡并启用，设好 MTU 和 MAC。
    pub fn open(c: &Config) -> io::Result<Tun> {
        check_mtu(c.mtu)?;
        let (dev, name) = sys::Dev::open(c)?;
        Ok(Tun { name, dev })
    }
    /// 使用系统给的三层网卡：安卓 VpnService（IP 包）、iOS 的 utun（带 4 字节族头）。
    ///
    /// 接管 fd，丢弃时关闭；iOS 上系统仍持有原来的 fd，应传入 dup 之后的。
    #[cfg(unix)]
    pub fn from_fd(fd: std::os::fd::RawFd, mtu: u16) -> io::Result<Tun> {
        check_mtu(mtu)?;
        Ok(Tun { name: plain::name(fd), dev: sys::Dev::from_fd(fd)? })
    }
    pub fn name(&self) -> &str {
        &self.name
    }
    /// 可读时表示有包要取。
    pub fn watch(&self) -> Watch {
        self.dev.watch()
    }
    /// 读一次。大包先整个交给 route；返回 `Some((标记, 内层包上限))` 时切成不超过上限的包，逐个交给 out。
    /// 返回 `Ok(false)` 表示已读空。
    ///
    /// - route 看到的普通包校验和已经完整，可以修改（例如收紧 SYN 里的 MSS），但要自己更新校验和；
    ///   大包的传输层校验和还没有填，修改头部不必管它。
    /// - 不要在 route 里比较包长：TCP 会按上限重切，UDP 大包会按原来的边界切开。切开后仍超过上限的
    ///   （UDP、ICMP 等不能重切）照样交给 out，由 out 分片或回复「包过大」。
    /// - Tap 模式下，包和上限都含 14 字节以太头。
    pub fn read<T: Copy>(&mut self, route: impl FnOnce(&mut [u8]) -> Option<(T, usize)>, out: impl FnMut(T, Buf)) -> io::Result<bool> {
        self.dev.read(route, out)
    }
    /// 写入一个包。相邻的同一条 TCP 流会合并，因此每批写完后必须调用 flush。
    pub fn write(&mut self, pkt: &[u8]) {
        self.dev.write(pkt)
    }
    pub fn flush(&mut self) {
        self.dev.flush()
    }
}

/// 上限保证每个包连同以太头都放得进 `Buf`。
fn check_mtu(mtu: u16) -> io::Result<()> {
    if (576..=1500).contains(&mtu) {
        return Ok(());
    }
    Err(io::Error::new(io::ErrorKind::InvalidInput, format!("MTU 必须在 576 到 1500 之间：{mtu}")))
}

/// 给错误加上说明。
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn explain(what: impl std::fmt::Display, e: io::Error) -> io::Error {
    io::Error::new(e.kind(), format!("{what}：{e}"))
}
