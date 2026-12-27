//! macOS：utun 和命令行网络配置。只保证能编译，没有在真机上测试过。
use crate::cmd::run;
use crate::net::Errors;
use crate::{Config, Mode, NetConf, explain, plain};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
use wwg_base::Prefix;

pub use crate::plain::Plain as Dev;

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
            fd
        };
        let name = plain::name(fd.as_raw_fd());
        run("ifconfig", &[&name, "mtu", &c.mtu.to_string(), "up"], "")?;
        Ok((Dev::from_fd(fd.into_raw_fd())?, name))
    }
}

/// 已经生效的状态。承载套接字应绑定到物理网卡（IP_BOUND_IF），因此不使用 mark。
pub struct Host {
    name: String,
    mtu: u16,
    addrs: Vec<Prefix>,
    /// 网段，以及是否为阻断。
    routes: Vec<(Prefix, bool)>,
    dns: Option<String>,
}

impl Host {
    pub fn new(name: &str) -> io::Result<Host> {
        Ok(Host { name: name.into(), mtu: 0, addrs: vec![], routes: vec![], dns: None })
    }
    fn addr(&self, add: bool, a: &Prefix) -> io::Result<()> {
        let ip = a.addr.to_string();
        let args = match (a.is_ipv4(), add) {
            (true, true) => vec!["inet", &ip, &ip, "netmask", "255.255.255.255", "alias"],
            (true, false) => vec!["inet", &ip, "-alias"],
            (false, true) => vec!["inet6", &ip, "prefixlen", "128", "alias"],
            (false, false) => vec!["inet6", &ip, "-alias"],
        };
        run("ifconfig", &[&[&self.name[..]], &args[..]].concat(), "").map(drop)
    }
    fn route(&self, add: bool, &(to, block): &(Prefix, bool)) -> io::Result<()> {
        let family = if to.is_ipv4() { "-inet" } else { "-inet6" };
        let via = if block { [if to.is_ipv4() { "127.0.0.1" } else { "::1" }, "-reject"] } else { ["-interface", &self.name] };
        let to = to.to_string();
        run("route", &[&["-q", "-n", if add { "add" } else { "delete" }, family, &to][..], &via].concat(), "").map(drop)
    }
    pub fn apply(&mut self, c: &NetConf) -> io::Result<()> {
        let mut err = Errors::default();
        let no = |s| io::Result::<()>::Err(io::Error::new(io::ErrorKind::Unsupported, s));
        if !c.forward.is_empty() {
            err.note("转发", no("macOS 上还不支持作为内网路由或出口"));
        }
        if c.mtu != 0 && c.mtu != self.mtu && err.note("设置 MTU", run("ifconfig", &[&self.name, "mtu", &c.mtu.to_string()], "")) {
            self.mtu = c.mtu;
        }
        let old = std::mem::take(&mut self.addrs);
        let (keep, gone): (Vec<_>, Vec<_>) = old.into_iter().partition(|a| c.addrs.contains(a));
        for a in gone {
            err.note(format!("删除地址 {a}"), self.addr(false, &a));
        }
        self.addrs = keep;
        for a in &c.addrs {
            if !self.addrs.contains(a) && err.note(format!("添加地址 {a}"), self.addr(true, a)) {
                self.addrs.push(*a);
            }
        }

        let mut want: Vec<_> = c.routes.iter().filter(|r| !r.is_default()).map(|r| (*r, false)).collect();
        // 用两个 /1 盖住默认路由，不动原来的那条。
        let halves = |a: &str, b: &str, block| [a, b].map(|p| (p.parse().unwrap(), block));
        if let Some(e) = c.exit {
            if !e.lan {
                err.note("出口", no("macOS 上还不支持阻断直连网段"));
            }
            // 出口不支持的地址族要阻断，除非允许走原来的网络。
            if e.v4 || !c.fallback {
                want.extend(halves("0.0.0.0/1", "128.0.0.0/1", !e.v4));
            }
            if e.v6 || !c.fallback {
                want.extend(halves("::/1", "8000::/1", !e.v6));
            }
        }
        let old = std::mem::take(&mut self.routes);
        let (keep, gone): (Vec<_>, Vec<_>) = old.into_iter().partition(|r| want.contains(r));
        for r in gone {
            err.note(format!("删除路由 {}", r.0), self.route(false, &r));
        }
        self.routes = keep;
        for r in want {
            if !self.routes.contains(&r) && err.note(format!("添加路由 {}", r.0), self.route(true, &r)) {
                self.routes.push(r);
            }
        }

        let key = format!("State:/Network/Service/wwg-{}/DNS", self.name);
        // 搜索域来自控制器，会写进 scutil 的脚本。
        let ok = |d: &&String| !d.is_empty() && d.bytes().all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c));
        let search: Vec<&str> = c.search.iter().filter(ok).map(|s| &s[..]).collect();
        // 本来只交出这些域名时，全都不合法也不能变成交出全部。
        let all = c.exit.is_some() || c.whole || c.search.is_empty() && c.split.is_empty();
        let split: Vec<&str> = search.iter().copied().chain(c.split.iter().filter(ok).map(|s| &s[..])).collect();
        let dns = (!c.dns.is_empty() && (all || !split.is_empty())).then(|| {
            let ips: Vec<String> = c.dns.iter().map(|a| a.to_string()).collect();
            let mut s = format!("d.init\nd.add ServerAddresses * {}\n", ips.join(" "));
            if !search.is_empty() {
                s += &format!("d.add SearchDomains * {}\n", search.join(" "));
            }
            // 空字符串匹配所有域名。
            s += &format!("d.add SupplementalMatchDomains * {}\nset {key}\n", if all { "\"\"".into() } else { split.join(" ") });
            s
        });
        if dns != self.dns && err.note("设置 DNS", run("scutil", &[], dns.as_deref().unwrap_or(&format!("remove {key}\n")))) {
            self.dns = dns;
        }
        err.done()
    }
}
