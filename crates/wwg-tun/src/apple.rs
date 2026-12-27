//! macOS：utun 网卡、路由、防火墙（pf）和 DNS。
//!
//! 不改默认路由，因此系统和别的程序仍知道上网的网卡是哪张；承载逐包指明从哪张物理网卡出去（见 wwg-carrier），
//! 不需要 fwmark。路由怎样安排见 [`plan`]。
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]
mod dns;
#[cfg(target_os = "macos")]
mod host;
mod left;
mod pf;
mod plan;
#[cfg(target_os = "macos")]
mod route;
mod table;

#[cfg(target_os = "macos")]
pub use self::{
    host::{Host, clean},
    left::paths,
    route::on_change,
    utun::Dev,
};

#[cfg(target_os = "macos")]
mod utun {
    use crate::{Config, Mode, explain, plain};
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};

    pub use crate::plain::Plain as Dev;

    // net/if_utun.h
    const UTUN_OPT_MAX_PENDING_PACKETS: libc::c_int = 16;
    /// 系统最多替我们攒多少个包。默认只有 1 个，而进程要隔零点几毫秒才来取一次，其余的都会卡在后面。
    const PENDING: u32 = 1024;

    impl Dev {
        pub fn open(c: &Config) -> io::Result<(Dev, String)> {
            if c.mode == Mode::Tap {
                return Err(io::Error::new(io::ErrorKind::Unsupported, "macOS 没有二层虚拟网卡"));
            }
            // 单元号 = 编号 + 1；0 表示由系统选。
            let unit = c.name.strip_prefix("utun").and_then(|n| n.parse::<u32>().ok()).map_or(0, |n| n.saturating_add(1));
            let fail = |what| explain(what, io::Error::last_os_error());
            // 安全性：各结构体都是纯数据，全零有效；长度参数与实际大小一致；fd 只由这里持有。
            let fd = unsafe {
                let fd = libc::socket(libc::PF_SYSTEM, libc::SOCK_DGRAM, libc::SYSPROTO_CONTROL);
                if fd < 0 {
                    return Err(fail("无法建立 utun（需要 root）"));
                }
                let fd = OwnedFd::from_raw_fd(fd);
                libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
                let mut info: libc::ctl_info = std::mem::zeroed();
                for (d, s) in info.ctl_name.iter_mut().zip(b"com.apple.net.utun_control") {
                    *d = *s as _;
                }
                if libc::ioctl(fd.as_raw_fd(), libc::CTLIOCGINFO, &mut info) < 0 {
                    return Err(fail("系统没有 utun"));
                }
                let mut a: libc::sockaddr_ctl = std::mem::zeroed();
                let len = size_of_val(&a) as libc::socklen_t;
                (a.sc_len, a.sc_family, a.ss_sysaddr) = (len as u8, libc::AF_SYSTEM as u8, libc::AF_SYS_CONTROL as u16);
                (a.sc_id, a.sc_unit) = (info.ctl_id, unit);
                if libc::connect(fd.as_raw_fd(), (&raw const a).cast(), len) < 0 {
                    return Err(fail("无法建立 utun（需要 root）"));
                }
                // 设不上只是慢一些。
                let most = PENDING;
                let n = size_of_val(&most) as libc::socklen_t;
                libc::setsockopt(fd.as_raw_fd(), libc::SYSPROTO_CONTROL, UTUN_OPT_MAX_PENDING_PACKETS, (&raw const most).cast(), n);
                fd
            };
            let name = plain::name(fd.as_raw_fd());
            crate::cmd::run("ifconfig", &[&name, "mtu", &c.mtu.to_string(), "up"], "")?;
            Ok((Dev::from_fd(fd.into_raw_fd())?, name))
        }
    }
}
