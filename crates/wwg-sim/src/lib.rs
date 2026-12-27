//! 测试用的链路模拟器：在两个网络命名空间的 TUN 网卡之间转发真实的 IP 包，加入限速、排队、延迟和丢包。
//! 只能在 Linux 上运行，在其他平台上是空库。
#![cfg(target_os = "linux")]
mod cli;
mod engine;
mod shape;
pub mod sys;

pub use cli::run;
