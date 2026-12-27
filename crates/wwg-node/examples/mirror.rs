//! 在同一台 Mac 上扮演网络里的另一台设备，供 apps/macos/test.sh 检查客户端用。macOS 没有网络命名空间，两个实例的
//! 路由会互相冲突，所以它的网卡不是真的：
//!
//! - 发往它的包，来源和目的对调后送回去。连接 `它的地址:端口`，实际连到的就是本机的同一个端口，两端都是系统的协议栈。
//! - 它同时当出口，扮演整个互联网：答复 ping，并在任何地址的 80 端口回答一个网页，写着请求来自哪里。
//!
//! 用法：`mirror --state 目录 --socket 路径`，加入网络用 `wwg --socket 路径 join`。
#[cfg(unix)]
mod unix {
    use std::io;
    use std::net::{Ipv4Addr, SocketAddr};
    use std::os::fd::{AsRawFd, IntoRawFd, OwnedFd};
    use std::os::unix::net::UnixDatagram;
    use std::sync::{Arc, Mutex};
    use wwg_node::client::{App, Node, Options, System};
    use wwg_tun::{NetConf, Tun};

    /// 苹果的 utun 每个包前面有 4 字节的地址族。
    const HEAD: usize = if cfg!(target_vendor = "apple") { 4 } else { 0 };

    fn sum(parts: &[&[u8]]) -> [u8; 2] {
        let words = parts.iter().flat_map(|p| p.chunks(2)).map(|w| u32::from(w[0]) << 8 | u32::from(*w.get(1).unwrap_or(&0)));
        let mut s: u32 = words.sum();
        while s >> 16 != 0 {
            s = (s & 0xffff) + (s >> 16);
        }
        (!s as u16).to_be_bytes()
    }
    /// 来源和目的对调，校验和不变。
    fn flip(p: &mut [u8]) {
        if p[0] >> 4 == 4 {
            let (a, b) = p[12..20].split_at_mut(4);
            a.swap_with_slice(b);
        } else {
            let (a, b) = p[8..40].split_at_mut(16);
            a.swap_with_slice(b);
        }
    }
    /// 互联网的答复：ping，以及只有一页的网站。不重传，丢了由对方重发。
    fn internet(p: &[u8]) -> Vec<Vec<u8>> {
        let (from, to, body) = (&p[12..16], &p[16..20], &p[20..]);
        let ip = |body: Vec<u8>| {
            let mut h = [&[0x45, 0], &(20 + body.len() as u16).to_be_bytes()[..], &[0, 0, 0x40, 0, 64, p[9], 0, 0], to, from].concat();
            let c = sum(&[&h]);
            h[10..12].copy_from_slice(&c);
            [h, body].concat()
        };
        if p[9] == 1 && body[0] == 8 {
            let mut b = [&[0, 0, 0, 0], &body[4..]].concat();
            let c = sum(&[&b]);
            b[2..4].copy_from_slice(&c);
            return vec![ip(b)];
        }
        if p[9] != 6 || body[2..4] != [0, 80] || body[13] & 4 != 0 {
            return vec![];
        }
        let word = |at: usize| u32::from_be_bytes(body[at..at + 4].try_into().unwrap());
        let (seq, ack, data) = (word(4), word(8), &body[(body[12] >> 4) as usize * 4..]);
        let tcp = |seq: u32, ack: u32, flags: u8, data: &[u8]| {
            let mut t = [&body[2..4], &body[..2], &seq.to_be_bytes(), &ack.to_be_bytes(), &[0x50, flags, 0xff, 0xff, 0, 0, 0, 0], data].concat();
            let c = sum(&[to, from, &[0, 6], &(t.len() as u16).to_be_bytes(), &t]);
            t[16..18].copy_from_slice(&c);
            ip(t)
        };
        match body[13] & 3 {
            2 => vec![tcp(0, seq.wrapping_add(1), 0x12, &[])],
            fin if fin == 1 || !data.is_empty() => {
                let page =
                    format!("经出口到达 {}，来自 {}\n", Ipv4Addr::from(<[u8; 4]>::try_from(to).unwrap()), Ipv4Addr::from(<[u8; 4]>::try_from(from).unwrap()));
                let page =
                    format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{page}", page.len());
                let next = seq.wrapping_add(data.len() as u32 + fin as u32);
                if data.is_empty() { vec![tcp(ack, next, 0x10, &[])] } else { vec![tcp(ack, next, 0x19, page.as_bytes())] }
            }
            _ => vec![],
        }
    }

    #[derive(Default)]
    struct Mirror {
        last: Mutex<Option<NetConf>>,
    }
    impl System for Mirror {
        fn apply(&self, c: &NetConf) -> io::Result<Option<Tun>> {
            let mut last = self.last.lock().unwrap();
            if last.as_ref().is_some_and(|l| (&l.addrs, l.mtu) == (&c.addrs, c.mtu)) {
                return Ok(None);
            }
            let (ours, theirs) = UnixDatagram::pair()?;
            for s in [&ours, &theirs] {
                for what in [libc::SO_RCVBUF, libc::SO_SNDBUF] {
                    let size: libc::c_int = 4 << 20;
                    // 安全性：只读取 size，长度与类型一致。
                    unsafe { libc::setsockopt(s.as_raw_fd(), libc::SOL_SOCKET, what, (&raw const size).cast(), 4) };
                }
            }
            let own: Vec<_> = c.addrs.iter().map(|a| a.addr).collect();
            std::thread::spawn(move || {
                let mut b = [0u8; 2048];
                while let Ok(n) = ours.recv(&mut b) {
                    let p = &mut b[HEAD..n];
                    let mine = p[0] >> 4 == 6 || own.contains(&Ipv4Addr::from(<[u8; 4]>::try_from(&p[16..20]).unwrap()).into());
                    if mine {
                        flip(p);
                        send(&ours, &b[..n]);
                    } else {
                        internet(p).iter().for_each(|r| send(&ours, &[&b[..HEAD], r].concat()));
                    }
                }
            });
            *last = Some(c.clone());
            Tun::from_fd(OwnedFd::from(theirs).into_raw_fd(), c.mtu).map(Some)
        }
        fn resolve(&self, host: &str, port: u16) -> Vec<SocketAddr> {
            std::net::ToSocketAddrs::to_socket_addrs(&(host, port)).into_iter().flatten().collect()
        }
        fn dns(&self) -> Vec<SocketAddr> {
            std::env::var("MIRROR_DNS").ok().and_then(|a| a.parse().ok()).into_iter().collect()
        }
    }
    /// 满了就等一会儿，和真的网卡一样排队。
    fn send(s: &UnixDatagram, p: &[u8]) {
        while let Err(e) = s.send(p) {
            if e.raw_os_error() != Some(libc::ENOBUFS) {
                return;
            }
            std::thread::sleep(std::time::Duration::from_micros(200));
        }
    }

    pub fn main() {
        let arg = |name: &str| std::env::args().skip_while(|a| a != name).nth(1).unwrap_or_else(|| panic!("缺少 {name}"));
        let app = App { system: Arc::new(Mirror::default()), protect: None, name: "nas".into(), os: "Linux".into(), kernel: String::new() };
        let n = Node::new(Options { state: arg("--state").into(), socket: arg("--socket").into(), headless: false, app: Some(app) }).unwrap();
        n.run(|| false).unwrap();
    }
}

fn main() {
    #[cfg(unix)]
    unix::main();
}
