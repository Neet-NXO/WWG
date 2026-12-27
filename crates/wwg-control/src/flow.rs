//! 流量记录：设备告诉控制台自己与别的成员之间有过哪些连接。只在管理员打开以后才有，见 [`crate::view::View::log`]。
//!
//! 一条连接由两端各报各的。连接很长时分几次报，每次只写新增的部分，编号相同。
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use wwg_crypto::NodeId;

/// 一条消息里最多几条。
pub const FLOWS: usize = 100;
/// 域名太长的不带。
pub const NAME: usize = 128;

fn zero<T: Default + PartialEq>(x: &T) -> bool {
    *x == T::default()
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Flow {
    pub id: u64,
    /// 包是与这个成员之间收发的。它可能只是代为转发。
    pub peer: NodeId,
    /// 发起的一方和另一方；没有端口的协议，端口为 0。
    pub from: (IpAddr, u16),
    pub to: (IpAddr, u16),
    pub proto: u8,
    /// 由报告的设备这一侧发起。
    #[serde(default, skip_serializing_if = "zero")]
    pub ours: bool,
    /// 这次所报的一段从何时到何时，Unix 毫秒。
    pub since: u64,
    pub until: u64,
    /// 这一段里开始了、结束了。
    #[serde(default, skip_serializing_if = "zero")]
    pub start: bool,
    #[serde(default, skip_serializing_if = "zero")]
    pub end: bool,
    /// 被策略拦下的包数。
    #[serde(default, skip_serializing_if = "zero")]
    pub drops: u32,
    /// 收、发的包数和字节数。管理员没有要求统计时都是 0。
    #[serde(default, skip_serializing_if = "zero")]
    pub rx: (u64, u64),
    #[serde(default, skip_serializing_if = "zero")]
    pub tx: (u64, u64),
    /// 按域名访问时，另一方的域名。
    #[serde(default, skip_serializing_if = "zero")]
    pub name: String,
}
