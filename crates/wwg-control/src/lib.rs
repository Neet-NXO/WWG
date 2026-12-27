//! 控制面：加入码、控制消息、签名成员表、控制器和成员两端的状态机。
//! 不做 I/O，不读时钟；时间一律是外部传入的 Unix 秒。
mod admin;
pub mod bundle;
mod client;
mod codec;
mod controller;
pub mod flow;
mod join;
pub mod live;
mod lpm;
mod map;
mod msg;
mod noks;
pub mod proof;
mod sheet;
pub mod view;

pub use admin::{Auto, CodeInfo, Command, Grant, MemberInfo, OfferInfo, PendingInfo, Reply, Settings};
pub use client::{Client, Event, Local};
pub use controller::{Action, Controller, Site, Via};
pub use join::{Address, Host, JoinCode};
pub use lpm::Lpm;
pub use map::{Change, MAX_MEMBERS, Mac, Map, Member, Reject, derive_ip6, derive_mac, net6};
pub use msg::*;
pub use noks::{Nok, Noks};
pub use view::View;
pub use wwg_crypto::NodeId;
