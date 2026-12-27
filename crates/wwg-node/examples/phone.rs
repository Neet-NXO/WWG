//! 在 Linux 上扮演手机应用，用来检查 `Options::app` 这条路：网卡、路由和 DNS 由“应用”照节点给的配置设置，
//! 节点只读写它交来的描述符；停下之后在同一个进程里重新启动。供 tests/net/test_mesh.py 的 app 一项使用。
//!
//! 用法与 `wwg up` 相同：`phone up --state 目录 --socket 路径`。环境变量 PHONE_DNS 是原来的网络所用的 DNS 服务器，
//! PHONE_HOSTS 是经原来的网络能解析到的域名，写成 `域名=地址`。
#[cfg(target_os = "linux")]
mod linux {
    use std::io;
    use std::net::{IpAddr, SocketAddr};
    use std::os::fd::{AsRawFd, IntoRawFd};
    use std::process::Command;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};
    use wwg_node::client::{App, Handle, Node, Options, System};
    use wwg_tun::{NetConf, Tun};

    const TABLE: &str = "77";
    /// 套接字带上这个标记就绕开隧道，相当于 VpnService.protect。
    const MARK: i32 = 77;

    fn protect(fd: i32) -> bool {
        // 安全性：只读取 MARK，长度与类型一致。
        unsafe { libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_MARK, (&MARK as *const i32).cast(), 4) == 0 }
    }
    fn ip(args: &str) -> io::Result<()> {
        let out = Command::new("ip").args(args.split(' ')).output()?;
        if out.status.success() { Ok(()) } else { Err(io::Error::other(format!("ip {args}：{}", String::from_utf8_lossy(&out.stderr).trim()))) }
    }
    /// 普通的三层网卡，每次读写一个 IP 包，与 VpnService 给的一样。
    fn open() -> io::Result<(i32, String)> {
        let f = std::fs::File::options().read(true).write(true).open("/dev/net/tun")?;
        let mut req = [0u8; 40];
        req[..7].copy_from_slice(b"phone%d");
        req[16..18].copy_from_slice(&((libc::IFF_TUN | libc::IFF_NO_PI) as u16).to_ne_bytes());
        // 安全性：ifreq 有 40 字节，内核只读写这么多。
        if unsafe { libc::ioctl(f.as_raw_fd(), libc::TUNSETIFF as _, req.as_mut_ptr()) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let name = String::from_utf8_lossy(&req[..16]).trim_end_matches('\0').to_string();
        Ok((f.into_raw_fd(), name))
    }

    #[derive(Default)]
    struct Phone {
        last: Mutex<Option<NetConf>>,
    }
    impl System for Phone {
        fn apply(&self, c: &NetConf) -> io::Result<Option<Tun>> {
            let mut last = self.last.lock().unwrap();
            if last.as_ref() == Some(c) {
                return Ok(None);
            }
            let (fd, name) = open()?;
            let tun = Tun::from_fd(fd, c.mtu)?;
            let v6 = std::path::Path::new("/proc/sys/net/ipv6").exists();
            let usable = |a: &IpAddr| a.is_ipv4() || v6;
            for a in c.addrs.iter().filter(|a| usable(&a.addr)) {
                ip(&format!("addr add {a} dev {name}"))?;
            }
            ip(&format!("link set {name} up mtu {}", c.mtu))?;
            let mut to: Vec<String> = c.routes.iter().filter(|r| usable(&r.addr)).map(|r| r.to_string()).collect();
            to.extend(c.exit.filter(|e| e.v4).map(|_| "default".into()));
            for r in &to {
                ip(&format!("route replace {r} dev {name} table {TABLE}"))?;
            }
            // 换了配置而网卡没有了的路由，随旧网卡一起消失。
            let dns: String = c.dns.iter().map(|a| format!("nameserver {a}\n")).collect();
            std::fs::write("/etc/resolv.conf", dns)?;
            println!("应用建立了 {name}");
            *last = Some(c.clone());
            Ok(Some(tun))
        }
        fn resolve(&self, host: &str, port: u16) -> Vec<SocketAddr> {
            println!("应用解析 {host}");
            let hosts = std::env::var("PHONE_HOSTS").unwrap_or_default();
            hosts
                .split(' ')
                .filter_map(|h| h.split_once('='))
                .filter(|h| h.0 == host)
                .filter_map(|h| Some((h.1.parse::<IpAddr>().ok()?, port).into()))
                .collect()
        }
        fn dns(&self) -> Vec<SocketAddr> {
            std::env::var("PHONE_DNS").ok().and_then(|a| Some((a.parse::<IpAddr>().ok()?, 53).into())).into_iter().collect()
        }
    }

    pub fn main() {
        let arg = |name: &str| std::env::args().skip_while(|a| a != name).nth(1).unwrap_or_else(|| panic!("缺少 {name}"));
        let (state, socket) = (arg("--state"), arg("--socket"));
        for v in ["", "-6 "] {
            let _ = ip(&format!("{v}rule add pref 100 not fwmark {MARK} table {TABLE}"));
        }
        let now: Arc<Mutex<Option<Handle>>> = Default::default();
        let h = now.clone();
        wwg_tun::on_change(move || {
            if let Some(h) = &*h.lock().unwrap() {
                h.network_changed();
            }
        })
        .unwrap();
        let threads = || -> Vec<String> {
            let all = std::fs::read_dir("/proc/self/task").unwrap().flatten();
            all.filter_map(|t| std::fs::read_to_string(t.path().join("comm")).ok()).map(|n| n.trim().to_string()).collect()
        };
        loop {
            let app =
                App { system: Arc::new(Phone::default()), protect: Some(protect), name: "Pixel 8 Pro".into(), os: "Android 15".into(), kernel: "6.6".into() };
            let n = Node::new(Options { state: (&state).into(), socket: (&socket).into(), headless: false, app: Some(app) }).unwrap();
            *now.lock().unwrap() = Some(n.handle());
            n.run(|| false).unwrap();
            *now.lock().unwrap() = None;
            // 正在问的 DNS、端口映射等线程要一小会儿才结束。只剩主线程和上面那个通知网络变化的。
            let end = Instant::now() + Duration::from_secs(9);
            while threads().len() > 2 && Instant::now() < end {
                std::thread::sleep(Duration::from_millis(50));
            }
            println!("停下之后的线程：{}", threads().join("、"));
        }
    }
}

fn main() {
    #[cfg(target_os = "linux")]
    linux::main();
}
