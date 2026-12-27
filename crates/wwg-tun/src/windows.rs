//! Windows 后端，尚未实现：打开网卡一律返回 Unsupported。
use crate::{Config, NetConf};
use std::io;
use std::net::IpAddr;
use wwg_base::{Buf, Watch};

pub enum Dev {}
impl Dev {
    /// 返回网卡和它的名字。
    pub fn open(_: &Config) -> io::Result<(Dev, String)> {
        Err(io::ErrorKind::Unsupported.into())
    }
    pub fn watch(&self) -> Watch {
        match *self {}
    }
    pub fn read<T: Copy>(&mut self, _: impl FnOnce(&mut [u8]) -> Option<(T, usize)>, _: impl FnMut(T, Buf)) -> io::Result<bool> {
        match *self {}
    }
    pub fn write(&mut self, _: &[u8]) {
        match *self {}
    }
    pub fn flush(&mut self) {
        match *self {}
    }
}

pub enum Host {}
impl Host {
    pub fn new(_: &str) -> io::Result<Host> {
        Err(io::ErrorKind::Unsupported.into())
    }
    pub fn apply(&mut self, _: &NetConf) -> io::Result<()> {
        match *self {}
    }
}

/// 尚未实现。
pub fn addresses() -> Vec<(String, IpAddr, u8)> {
    vec![]
}
