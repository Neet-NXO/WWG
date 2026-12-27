//! 节点程序的各部分：事件循环（core）、对端表（table）、会话与链路的连接（chan）、
//! 找路（dial）、中继（relay）、代成员解析域名（dns）、测试（test）、测速模式（bench）、收集诊断资料（diag）、出示证书（certs）；
//! 以及用它们组成的成员（client）、控制器（ctl）、它的网页控制台（web）和本地命令接口（api）。
/// 找路的过程，用来排查连接问题：设置了环境变量 WWG_TRACE 时写到标准错误，收集诊断资料时可以记在内存里。
/// 时间取自系统时钟，便于对照几台机器的记录。
macro_rules! trace {
    ($($x:tt)*) => {
        if crate::logs::tracing() {
            crate::logs::trace(format_args!($($x)*));
        }
    };
}
pub mod api;
mod bench;
mod certs;
mod chan;
pub mod cli;
pub mod client;
mod core;
pub mod ctl;
mod diag;
mod dial;
mod dns;
mod far;
pub mod files;
mod guard;
mod hub;
mod info;
mod installer;
mod logs;
mod memo;
mod names;
mod relay;
mod service;
mod table;
mod test;
#[cfg(test)]
mod tests;
mod web;
#[cfg(windows)]
mod win;

pub use crate::core::{Core, Note, Sock};
pub use bench::bench;
pub use table::{PeerId, Via};
pub use test::{Report, Way};
