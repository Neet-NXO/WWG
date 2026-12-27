//! Linux：/dev/net/tun，带 virtio 头，读写都支持大包；网络配置用 netlink。
mod dns;
mod firewall;
mod host;
mod lend;
mod monitor;
mod netlink;

use crate::offload::{self, Merge, VNET};
use crate::plain::{Plain, read_fd, write_fd};
use crate::{Config, Mode, explain};
pub use host::Host;
pub use monitor::on_change;
use netlink::Netlink;
use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::MetadataExt;
use wwg_base::{Buf, Watch};

pub enum Dev {
    Vnet { fd: OwnedFd, eth: bool, buf: Box<[u8]>, merge: Merge },
    Plain(Plain),
}

/// 网卡名会写进 nft 脚本和 /proc 路径，只接受普通字符。
fn check_name(name: &str) -> io::Result<()> {
    let rest = name.replacen("%d", "", 1);
    if name.is_empty() || name.len() > 15 || name.starts_with(['-', '.']) || !rest.bytes().all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c)) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("网卡名只能用字母、数字和 -_.，最长 15 个字符：{name}")));
    }
    Ok(())
}

/// 本实例留在 /etc 和 /run 里的文件用的名字：网卡名@网络命名空间的编号。
///
/// 网卡名只在一个命名空间里唯一，而 ip netns exec 之类的做法让几个命名空间共用这两个目录。
fn tag(name: &str) -> String {
    std::fs::metadata("/proc/thread-self/ns/net").map_or(name.into(), |m| format!("{name}@{}", m.ino()))
}
/// 留下这个名字的实例是否已经不在了。
fn gone(tag: &str) -> bool {
    let (name, ns) = tag.split_once('@').unwrap_or((tag, ""));
    if check_name(name).is_err() {
        return false;
    }
    if self::tag(name) == tag {
        return index(name).is_err();
    }
    // 看不到别的命名空间里的网卡；只要还有线程在里面，就当作实例还在。重启之后编号可能会变，也由这里认出来。
    let list = |d: std::path::PathBuf| std::fs::read_dir(d).into_iter().flatten().flatten().map(|e| e.path());
    let used = |id| list("/proc".into()).flat_map(|p| list(p.join("task"))).any(|t| std::fs::metadata(t.join("ns/net")).is_ok_and(|m| m.ino() == id));
    ns.parse().is_ok_and(|id| !used(id))
}
/// 这个实例所在的网络命名空间是不是挂在某个目录下（ip netns 就是这样做的）：里面没有进程了，它也还在，实例作过的改动也还在。
fn pinned(tag: &str) -> bool {
    let Some((_, ns)) = tag.split_once('@') else { return false };
    std::fs::read_to_string("/proc/self/mountinfo").is_ok_and(|s| s.lines().any(|l| l.split(' ').nth(3) == Some(&format!("net:[{ns}]"))))
}

impl Dev {
    pub fn open(c: &Config) -> io::Result<(Dev, String)> {
        check_name(&c.name)?;
        // 安全性：路径以零结尾；返回的 fd 只由这里持有。
        let fd = unsafe { libc::open(c"/dev/net/tun".as_ptr(), libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC) };
        if fd < 0 {
            return Err(explain("无法打开 /dev/net/tun（容器里需要映射这个设备）", io::Error::last_os_error()));
        }
        // 安全性：fd 刚刚打开。
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let eth = c.mode == Mode::Tap;
        let kind = if eth { libc::IFF_TAP } else { libc::IFF_TUN } | libc::IFF_NO_PI | libc::IFF_VNET_HDR;
        let mut req = [0u8; size_of::<libc::ifreq>()];
        req[..c.name.len()].copy_from_slice(c.name.as_bytes());
        req[16..18].copy_from_slice(&(kind as u16).to_ne_bytes());
        // 安全性：req 与 ifreq 一样大，内核只在其中读写。
        if unsafe { libc::ioctl(fd.as_raw_fd(), libc::TUNSETIFF as _, req.as_mut_ptr()) } < 0 {
            let e = io::Error::last_os_error();
            let why = if e.kind() == io::ErrorKind::PermissionDenied { "（需要 root 或 CAP_NET_ADMIN）" } else { "" };
            return Err(explain(format!("无法建立网卡 {}{why}", c.name), e));
        }
        let name = String::from_utf8_lossy(&req[..req.iter().position(|&c| c == 0).unwrap_or(16).min(16)]).to_string();
        let tcp = libc::TUN_F_CSUM | libc::TUN_F_TSO4 | libc::TUN_F_TSO6 | libc::TUN_F_TSO_ECN;
        // 安全性：这个 ioctl 的参数是整数。UDP 分段从内核 6.2 起才有，不支持时整个调用失败，退回只用 TCP。
        let set = |f: libc::c_uint| unsafe { libc::ioctl(fd.as_raw_fd(), libc::TUNSETOFFLOAD as _, f as libc::c_ulong) } == 0;
        if !set(tcp | libc::TUN_F_USO4 | libc::TUN_F_USO6) && !set(tcp) {
            return Err(explain("内核不支持分段卸载", io::Error::last_os_error()));
        }
        if !eth {
            // 三层网卡用不到链路本地地址；不关掉的话，内核会不时发出路由请求和组播报告。
            let _ = std::fs::write(format!("/proc/sys/net/ipv6/conf/{name}/addr_gen_mode"), "1");
        }
        let mac = (eth && c.mac != [0; 6]).then_some(&c.mac);
        Netlink::new()?.link(index(&name)?, c.mtu, mac.map(|m| &m[..])).map_err(|e| explain(format!("无法启用 {name}"), e))?;
        // 头部、两层 VLAN、最长的 IP 包。
        let buf = vec![0; VNET + 22 + 65535].into();
        Ok((Dev::Vnet { fd, eth, buf, merge: Merge::new(eth) }, name))
    }
    pub fn from_fd(fd: RawFd) -> io::Result<Dev> {
        Plain::from_fd(fd).map(Dev::Plain)
    }
    pub fn watch(&self) -> Watch {
        match self {
            Dev::Vnet { fd, .. } => fd.as_raw_fd(),
            Dev::Plain(p) => p.watch(),
        }
    }
    pub fn read<T: Copy>(&mut self, route: impl FnOnce(&mut [u8]) -> Option<(T, usize)>, mut out: impl FnMut(T, Buf)) -> io::Result<bool> {
        let (fd, eth, buf) = match self {
            Dev::Vnet { fd, eth, buf, .. } => (fd.as_raw_fd(), *eth, buf),
            Dev::Plain(p) => return p.read(route, out),
        };
        let Some(n) = read_fd(fd, buf)? else { return Ok(false) };
        if let Some((cut, p)) = offload::open(&mut buf[..n])
            && let Some((t, limit)) = route(p)
        {
            offload::split(p, eth, cut, limit, |b| out(t, b));
        }
        Ok(true)
    }
    pub fn write(&mut self, p: &[u8]) {
        match self {
            Dev::Vnet { fd, merge, .. } => merge.push(p, |h, p| write_fd(fd.as_raw_fd(), h, p)),
            Dev::Plain(d) => d.write(p),
        }
    }
    pub fn flush(&mut self) {
        match self {
            Dev::Vnet { fd, merge, .. } => merge.flush(|h, p| write_fd(fd.as_raw_fd(), h, p)),
            Dev::Plain(d) => d.flush(),
        }
    }
}

/// 网卡编号；不存在时返回错误。
fn index(name: &str) -> io::Result<u32> {
    let c = CString::new(name)?;
    // 安全性：参数以零结尾。
    match unsafe { libc::if_nametoindex(c.as_ptr()) } {
        0 => Err(explain(format!("找不到网卡 {name}"), io::Error::last_os_error())),
        i => Ok(i),
    }
}
