//! 安卓和 iOS：网卡和网络配置都由系统的 VPN 服务负责，这里只读写它给的 fd。
use crate::{Config, NetConf};
use std::io;

pub use crate::plain::Plain as Dev;

const HINT: &str = "手机上由系统的 VPN 服务建立和配置网卡，请用 from_fd";

impl Dev {
    pub fn open(_: &Config) -> io::Result<(Dev, String)> {
        Err(io::Error::new(io::ErrorKind::Unsupported, HINT))
    }
}

pub enum Host {}
impl Host {
    pub fn new(_: &str) -> io::Result<Host> {
        Err(io::Error::new(io::ErrorKind::Unsupported, HINT))
    }
    pub fn apply(&mut self, _: &NetConf) -> io::Result<()> {
        match *self {}
    }
}
