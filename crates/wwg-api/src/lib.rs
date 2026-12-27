//! 控制平面：与 NetBird 兼容的管理接口、登录、审计，以及把策略算成每台设备的视图。
//!
//! 控制器实现 [`Backend`]，把设备的事通过 [`Api::event`] 等告诉这里，用 [`Api::view`] 取每台设备的视图。

#[cfg(test)]
extern crate self as wwg_api;
#[cfg(test)]
#[path = "../examples/sim/mod.rs"]
mod sim;

mod api;
mod audit;
mod auth;
mod certs;
mod error;
mod fetch;
mod geo;
mod http;
mod link;
mod mail;
mod model;
mod oidc;
mod outlet;
mod plan;
mod roll;
mod store;
mod traffic;
mod util;
mod web;

pub use api::{Api, Options};
pub use geo::UPLOAD as GEO_UPLOAD;
pub use link::{Backend, Delay, Direction, Event, LinkStats, PathStats, TestRequest, TestResult, TestSample, Way};
pub use model::Info;
