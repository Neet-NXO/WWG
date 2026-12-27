//! 在新建的网络命名空间里用真实的内核测试。需要 root；没有时跳过并说明原因。
//!
//! 每个“主机”是一个线程，带着自己匿名的网络和挂载命名空间：不碰宿主机的默认命名空间和 /etc、/run，
//! 线程结束后由内核自动清理，测试中途崩溃也不会留下东西。
#![cfg(target_os = "linux")]
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::{AsRawFd, IntoRawFd};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::mpsc::{Sender, channel};
use std::thread::JoinHandle;
use std::time::Duration;
use wwg_base::{Prefix, Rng};
use wwg_tun::offload::{Cut, split};
use wwg_tun::{Config, Exit, Forward, Host, Mode, NetConf, Tun};

const MARK: u32 = 0x5757;

type Job = Box<dyn FnOnce() + Send>;
struct Ns {
    jobs: Sender<Job>,
    tid: i32,
}
impl Ns {
    fn new() -> Option<Ns> {
        Ns::start(|| {
            // 安全性：只影响本线程；字符串都以零结尾。
            let ok = unsafe {
                libc::unshare(libc::CLONE_NEWNET | libc::CLONE_NEWNS) == 0
                    && libc::mount(c"none".as_ptr(), c"/".as_ptr(), std::ptr::null(), libc::MS_REC | libc::MS_PRIVATE, std::ptr::null()) == 0
                    && libc::mount(c"tmpfs".as_ptr(), c"/run".as_ptr(), c"tmpfs".as_ptr(), 0, std::ptr::null()) == 0
            };
            if !ok {
                println!("跳过：不能建立命名空间：{}", std::io::Error::last_os_error());
                return false;
            }
            sh("mkdir /run/etc && cp -a /etc/. /run/etc && mount --bind /run/etc /etc && ip link set lo up");
            true
        })
    }
    /// 同一台主机上的另一个网络命名空间，共用 /etc 和 /run，就像 ip netns exec。
    fn sibling(&self) -> Ns {
        // 新线程继承这台主机的挂载命名空间。安全性：只影响新线程。
        self.run(|| Ns::start(|| unsafe { libc::unshare(libc::CLONE_NEWNET) == 0 }).unwrap())
    }
    fn start(enter: impl FnOnce() -> bool + Send + 'static) -> Option<Ns> {
        let (jobs, rx) = channel::<Job>();
        let (tx, tid) = channel();
        std::thread::spawn(move || {
            if enter() {
                // 新的网络命名空间沿用外面的设置，装了 Docker 的机器上转发是打开的。
                sh("echo 0 > /proc/sys/net/ipv4/ip_forward");
                // 安全性：没有参数，不会失败。
                let _ = tx.send(unsafe { libc::gettid() });
                rx.into_iter().for_each(|j| j());
            }
        });
        tid.recv().ok().map(|tid| Ns { jobs, tid })
    }
    /// 在这台“主机”上运行；里面建立的套接字和网卡一直属于它。
    fn run<T: Send + 'static>(&self, f: impl FnOnce() -> T + Send + 'static) -> T {
        let (tx, rx) = channel();
        self.jobs.send(Box::new(move || drop(tx.send(f())))).unwrap();
        rx.recv().expect("命名空间线程出错")
    }
    fn sh(&self, cmd: &str) -> String {
        let cmd = cmd.to_string();
        self.run(move || sh(&cmd))
    }
}
/// 运行命令，失败即中止。
fn sh(cmd: &str) -> String {
    let o = Command::new("sh").args(["-c", cmd]).output().unwrap();
    assert!(o.status.success(), "{cmd}\n{}", String::from_utf8_lossy(&o.stderr));
    String::from_utf8(o.stdout).unwrap()
}
fn hosts<const N: usize>() -> Option<[Ns; N]> {
    // 安全性：没有参数，不会失败。
    if unsafe { libc::geteuid() } != 0 {
        println!("跳过：需要 root");
        return None;
    }
    if !std::path::Path::new("/dev/net/tun").exists() || !["ip", "tc", "nft", "iptables"].iter().all(|c| Command::new(c).arg("-V").output().is_ok()) {
        println!("跳过：需要 /dev/net/tun 和 ip、tc、nft、iptables 命令");
        return None;
    }
    let v: Vec<Ns> = (0..N).map_while(|_| Ns::new()).collect();
    v.try_into().ok()
}
fn has_v6() -> bool {
    let ok = std::fs::exists("/proc/sys/net/ipv6/conf/all").unwrap();
    if !ok {
        println!("跳过 IPv6 部分：内核没有启用 IPv6");
    }
    ok
}

fn p(s: &str) -> Prefix {
    s.parse().unwrap()
}
fn tun(ns: &Ns, mode: Mode, mac: u8) -> Tun {
    ns.run(move || Tun::open(&Config { name: "wwg%d".into(), mode, mtu: 1420, mac: [2, 0, 0, 0, 0, mac] }).unwrap())
}
/// 关闭网卡，等它真正消失。别的测试正在启动命令时，刚分出的子进程会短暂地持有同一个 fd。
fn close(ns: &Ns, t: Tun) {
    let name = std::ffi::CString::new(t.name()).unwrap();
    drop(t);
    ns.run(move || {
        // 安全性：参数以零结尾。
        while unsafe { libc::if_nametoindex(name.as_ptr()) } != 0 {
            std::thread::sleep(Duration::from_millis(1));
        }
    });
}
/// 正常退出。
fn stop(ns: &Ns, (t, h): (Tun, Host)) {
    ns.run(move || drop(h));
    close(ns, t);
}
/// 崩溃：网卡随进程消失，来不及还原。
fn crash(ns: &Ns, (t, h): (Tun, Host)) {
    std::mem::forget(h);
    close(ns, t);
}
/// 重新启动后什么也不设置，直接正常退出。
fn restart(ns: &Ns, name: &str) {
    let c = Config { name: name.into(), mode: Mode::Tun, mtu: 1420, mac: [0; 6] };
    stop(
        ns,
        ns.run(move || {
            let t = Tun::open(&c).unwrap();
            let h = Host::new(&t).unwrap();
            (t, h)
        }),
    );
}
/// 建立网络配置；Tun 只在这一刻借用。
fn host(ns: &Ns, t: Tun, c: NetConf) -> (Tun, Host) {
    ns.run(move || {
        let mut h = Host::new(&t).unwrap();
        h.apply(&c).unwrap();
        (t, h)
    })
}
fn apply(ns: &Ns, mut h: Host, c: &NetConf) -> Host {
    let c = c.clone();
    ns.run(move || {
        h.apply(&c).unwrap();
        h
    })
}

fn refresh(ns: &Ns, mut h: Host) -> Host {
    ns.run(move || {
        h.refresh().unwrap();
        h
    })
}

#[derive(Default)]
struct Count {
    /// 读到的大包、切出的包、超过上限的包。
    big: AtomicU64,
    out: AtomicU64,
    over: AtomicU64,
}
/// 把两张网卡像网线一样接起来，代替隧道。
struct Wire {
    stop: Arc<AtomicBool>,
    count: Arc<Count>,
    thread: JoinHandle<[Tun; 2]>,
}
impl Wire {
    fn new(a: Tun, b: Tun, limit: usize) -> Wire {
        let (stop, count) = (Arc::new(AtomicBool::new(false)), Arc::new(Count::default()));
        let (s, c) = (stop.clone(), count.clone());
        let thread = std::thread::spawn(move || {
            let mut t = [a, b];
            while !s.load(Relaxed) {
                let mut fds = t.each_ref().map(|t| libc::pollfd { fd: t.watch(), events: libc::POLLIN, revents: 0 });
                // 安全性：fds 是两个元素的有效数组。
                unsafe { libc::poll(fds.as_mut_ptr(), 2, 50) };
                for _ in 0..2 {
                    let [from, to] = &mut t;
                    let route = |p: &mut [u8]| {
                        c.big.fetch_add((p.len() > 1500) as u64, Relaxed);
                        Some(((), limit))
                    };
                    let mut left = 32;
                    while left > 0
                        && from
                            .read(route, |_, s| {
                                c.out.fetch_add(1, Relaxed);
                                c.over.fetch_add((s.len() - 2 > limit) as u64, Relaxed);
                                to.write(&s[2..]);
                            })
                            .unwrap()
                    {
                        left -= 1;
                    }
                    to.flush();
                    t.swap(0, 1);
                }
            }
            t
        });
        Wire { stop, count, thread }
    }
    fn finish(self) -> [Tun; 2] {
        self.stop.store(true, Relaxed);
        self.thread.join().unwrap()
    }
}

/// 客户端连上服务端，双向同时传 size 字节并逐字节核对。返回服务端看到的客户端地址。
fn transfer(client: &Ns, server: &Ns, addr: &str, size: usize) -> String {
    let bind = if addr.contains(':') { "[::]:0" } else { "0.0.0.0:0" };
    let l = server.run(move || TcpListener::bind(bind).unwrap());
    let port = l.local_addr().unwrap().port();
    let to = if addr.contains(':') { format!("[{addr}]:{port}") } else { format!("{addr}:{port}") };
    let c = client.run(move || TcpStream::connect_timeout(&to.parse().unwrap(), Duration::from_secs(5)).unwrap());
    let (s, from) = l.accept().unwrap();
    let mut parts = vec![];
    for (i, sock) in [c, s].into_iter().enumerate() {
        sock.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        sock.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut tx = sock.try_clone().unwrap();
        parts.push(std::thread::spawn(move || {
            let mut r = Rng(i as u64);
            let mut buf = vec![0u8; 100_000];
            let mut left = size;
            while left > 0 {
                buf.chunks_mut(8).for_each(|c| c.copy_from_slice(&r.next().to_le_bytes()[..c.len()]));
                let n = left.min(buf.len());
                tx.write_all(&buf[..n]).unwrap();
                left -= n;
            }
            tx.shutdown(std::net::Shutdown::Write).unwrap();
        }));
        let mut rx = sock;
        parts.push(std::thread::spawn(move || {
            let mut r = Rng(1 - i as u64);
            let (mut buf, mut want) = (vec![0u8; 100_000], vec![0u8; 100_000]);
            let mut left = size;
            while left > 0 {
                let n = left.min(buf.len());
                rx.read_exact(&mut buf[..n]).unwrap();
                want.chunks_mut(8).for_each(|c| c.copy_from_slice(&r.next().to_le_bytes()[..c.len()]));
                assert!(buf[..n] == want[..n], "内容不一致");
                left -= n;
            }
            assert_eq!(rx.read(&mut buf).unwrap(), 0);
        }));
    }
    parts.into_iter().for_each(|t| t.join().unwrap());
    from.ip().to_string()
}
/// 网卡收到过多少个包，即写入的次数。
fn received(ns: &Ns, name: &str) -> u64 {
    let s = ns.sh(&format!("ip -s link show dev {name}"));
    let mut l = s.lines().skip_while(|l| !l.trim().starts_with("RX:")).skip(1);
    l.next().unwrap().split_whitespace().nth(1).unwrap().parse().unwrap()
}

#[test]
fn tcp_between_two_cards() {
    let Some([a, b]) = hosts() else { return };
    let v6 = has_v6();
    let conf = |i: u8| NetConf {
        addrs: vec![p(&format!("10.77.0.{i}")), p(&format!("fd77::{i}"))],
        routes: vec![p("10.77.0.0/24"), p("fd77::/64")],
        ..Default::default()
    };
    let (ta, ha) = host(&a, tun(&a, Mode::Tun, 0), conf(1));
    let (tb, hb) = host(&b, tun(&b, Mode::Tun, 0), conf(2));
    assert_eq!((ta.name(), tb.name()), ("wwg0", "wwg0"));
    let mut cards = [ta, tb];
    // 第二轮的上限小于网卡 MTU，大包要用更小的段重切。
    for limit in [1420, 1300] {
        let [ta, tb] = cards;
        let before = received(&a, "wwg0") + received(&b, "wwg0");
        let w = Wire::new(ta, tb, limit);
        transfer(&a, &b, "10.77.0.2", 60_000_000);
        if v6 {
            transfer(&a, &b, "fd77::2", 60_000_000);
        }
        let (big, out, over) = (w.count.big.load(Relaxed), w.count.out.load(Relaxed), w.count.over.load(Relaxed));
        let writes = received(&a, "wwg0") + received(&b, "wwg0") - before;
        println!("上限 {limit}：大包 {big}，切出 {out}，写入 {writes} 次");
        assert_eq!(over, 0);
        assert!(big > 1000 && out > 80_000, "大包没有切开：{big} {out}");
        assert!(writes * 4 < out, "没有合并：{out} 个包写了 {writes} 次");
        cards = w.finish();
    }
    // 先关网卡再还原配置，也不能出错。
    let [ta, tb] = cards;
    close(&a, ta);
    close(&b, tb);
    a.run(move || drop(ha));
    b.run(move || drop(hb));
}

#[test]
fn tap_carries_frames() {
    let Some([a, b]) = hosts() else { return };
    let (ta, tb) = (tun(&a, Mode::Tap, 1), tun(&b, Mode::Tap, 2));
    assert!(a.sh("ip link show wwg0").contains("link/ether 02:00:00:00:00:01"));
    // 带主机位的地址：系统自动加上直连路由，走 ARP。
    let conf = |i: u8| NetConf { addrs: vec![Prefix { addr: format!("10.78.0.{i}").parse().unwrap(), len: 24 }], ..Default::default() };
    let (ta, _ha) = host(&a, ta, conf(1));
    let (tb, _hb) = host(&b, tb, conf(2));
    let w = Wire::new(ta, tb, 1434);
    transfer(&a, &b, "10.78.0.2", 40_000_000);
    let (big, out, over) = (w.count.big.load(Relaxed), w.count.out.load(Relaxed), w.count.over.load(Relaxed));
    let writes = received(&a, "wwg0") + received(&b, "wwg0");
    println!("TAP：大包 {big}，切出 {out}，写入 {writes} 次");
    assert!(over == 0 && big > 500 && out > 50_000 && writes * 4 < out);
    w.finish();
}

/// 伪造一个没有校验和的大包。
fn crafted(v6: bool, udp: bool, data: &[u8]) -> (Vec<u8>, usize) {
    let l4 = if v6 { 40 } else { 20 };
    let hl = l4 + if udp { 8 } else { 32 };
    let mut h = vec![0u8; hl];
    let proto = if udp { 17 } else { 6 };
    if v6 {
        h[..8].copy_from_slice(&[0x60, 0, 0, 5, 0, 0, proto, 64]);
        (h[8], h[23], h[24], h[39]) = (0xfd, 1, 0xfd, 2);
    } else {
        h[..10].copy_from_slice(&[0x45, 0, 0, 0, 0xff, 0xf0, 0x40, 0, 64, proto]); // 标识会绕回
        h[12..20].copy_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2]);
    }
    h[l4..l4 + 4].copy_from_slice(&[0x30, 1, 0x30, 2]);
    if !udp {
        h[l4 + 4..l4 + 16].copy_from_slice(&[0xff, 0xff, 0xf0, 0, 1, 2, 3, 4, 0x80, 0x18, 1, 0]); // 序号会绕回，带 PSH
        h[l4 + 20..].copy_from_slice(&[1, 1, 8, 10, 0, 0, 0, 9, 0, 0, 0, 7]);
    }
    h.extend_from_slice(data);
    (h, hl)
}

/// 与内核自己的分段结果逐字节对照。用流量控制把一张网卡收到的包直接转给另一张，不经过协议栈，
/// 因此内核没有启用 IPv6 时也能核对 IPv6 的分段。
#[test]
fn agrees_with_kernel_segmentation() {
    let Some([a]) = hosts::<1>() else { return };
    let mut from = tun(&a, Mode::Tun, 0);
    // 一张不带附加头的普通网卡，大包由内核切开；顺便测试 from_fd。
    let mut plain = a.run(|| {
        let f = std::fs::File::options().read(true).write(true).open("/dev/net/tun").unwrap();
        let mut req = [0u8; 40];
        req[..5].copy_from_slice(b"plain");
        req[16..18].copy_from_slice(&((libc::IFF_TUN | libc::IFF_NO_PI) as u16).to_ne_bytes());
        // 安全性：req 与 ifreq 一样大。
        assert_eq!(unsafe { libc::ioctl(f.as_raw_fd(), libc::TUNSETIFF as _, req.as_mut_ptr()) }, 0);
        Tun::from_fd(f.into_raw_fd(), 1420).unwrap()
    });
    let mut whole = tun(&a, Mode::Tun, 0);
    assert_eq!((from.name(), plain.name(), whole.name()), ("wwg0", "plain", "wwg1"));
    a.sh("ip link set plain mtu 1420 up; tc qdisc add dev wwg0 ingress");
    let mut r = Rng(7);
    for (v6, udp) in [(false, false), (true, false), (false, true), (true, true)] {
        if v6 && udp && !has_v6() {
            continue; // 内核停用 IPv6 时不注册它的 UDP 分段；TCP 的不受影响
        }
        let data: Vec<u8> = (0..30_001).map(|_| r.next() as u8).collect();
        let (big, hl) = crafted(v6, udp, &data);
        let size = 1420 - hl;
        let mut want = vec![];
        split(&mut big.clone(), false, if udp { Cut::Udp(size) } else { Cut::Tcp(size) }, 1420, |b| want.push(b[2..].to_vec()));
        assert_eq!(want.len(), 30_001usize.div_ceil(size));
        for to in ["plain", "wwg1"] {
            a.sh(&format!(
                "tc filter del dev wwg0 parent ffff:; tc filter add dev wwg0 parent ffff: protocol all u32 match u32 0 0 action mirred egress redirect dev {to}"
            ));
            if udp {
                // 写回时不合并 UDP，这里直接写一个 UDP 大包，校验和字段填伪首部的和。
                let l4 = hl - 8;
                let mut b = big.clone();
                let len = b.len();
                if v6 {
                    b[4..6].copy_from_slice(&((len - 40) as u16).to_be_bytes());
                } else {
                    b[2..4].copy_from_slice(&(len as u16).to_be_bytes());
                    let c = !wwg_tun::offload::fold(wwg_tun::offload::sum(&b[..20]));
                    b[10..12].copy_from_slice(&c.to_ne_bytes());
                }
                b[l4 + 4..l4 + 6].copy_from_slice(&((len - l4) as u16).to_be_bytes());
                let pseudo = [&b[l4 - if v6 { 32 } else { 8 }..l4], &[0, 17], &((len - l4) as u16).to_be_bytes()].concat();
                let c = wwg_tun::offload::fold(wwg_tun::offload::sum(&pseudo));
                b[l4 + 6..l4 + 8].copy_from_slice(&c.to_ne_bytes());
                let mut raw = vec![1, 5];
                for v in [hl, size, l4, 6] {
                    raw.extend((v as u16).to_ne_bytes());
                }
                raw.extend(b);
                // 安全性：范围就是 raw。
                let n = unsafe { libc::write(from.watch(), raw.as_ptr().cast(), raw.len()) };
                assert_eq!(n, raw.len() as isize, "{}", std::io::Error::last_os_error());
            } else {
                want.iter().for_each(|p| from.write(p));
                from.flush();
            }
            let card = if to == "plain" { &mut plain } else { &mut whole };
            let (mut got, mut reads) = (vec![], 0);
            // 转交在软中断里完成，稍等即可。
            for _ in 0..100 {
                while card.read(|p| Some(((), p.len().min(1420))), |_, b| got.push(b[2..].to_vec())).unwrap() {
                    reads += 1;
                }
                if got.len() >= want.len() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            assert_eq!(got.len(), want.len(), "v6={v6} udp={udp} {to}");
            assert!(got == want, "v6={v6} udp={udp} {to}：与内核的结果不同");
            if to == "wwg1" {
                assert!(reads == 1, "v6={v6} udp={udp}：没有收到完整的大包，读了 {reads} 次");
            }
        }
    }
}

/// 合并出来的各种大包都要被内核原样接受：经内核转到另一张网卡，读出来再切开，应与写入的逐个相同。
fn round_trip(mode: Mode) {
    let Some([a]) = hosts::<1>() else { return };
    let (mut from, mut to) = (tun(&a, mode, 1), tun(&a, mode, 2));
    a.sh("tc qdisc add dev wwg0 ingress; tc filter add dev wwg0 parent ffff: protocol all u32 match u32 0 0 action mirred egress redirect dev wwg1");
    let mut r = Rng(8);
    let eth = mode == Mode::Tap;
    let l3 = |p: &[u8]| {
        if !eth {
            0
        } else if p[12] == 0x81 {
            18
        } else {
            14
        }
    };
    // 按源端口分流，只比较流内的先后。
    let flow = |p: &[u8]| p[l3(p) + if p[l3(p)] >> 4 == 6 { 41 } else { 21 }] as usize;
    // IPv4 的标识和头部校验和会变，不比较。
    let plain = |p: &[u8]| {
        let (mut v, l3) = (p.to_vec(), l3(p));
        if p[l3] >> 4 == 4 {
            v[l3 + 4..l3 + 6].fill(0);
            v[l3 + 10..l3 + 12].fill(0);
        }
        v
    };
    let mut total = 0;
    for round in 0..300 {
        let (mut want, mut got) = (vec![vec![]; 4], vec![vec![]; 4]);
        let mut runs: Vec<Vec<_>> = (0..1 + r.below(4) as u8)
            .map(|i| {
                let v6 = r.below(2) == 1;
                let size = [1, 7, 100, 536, 1348][r.below(5) as usize];
                let n = 1 + r.below(size.min(300) as u64 * 60) as usize;
                let (mut big, hl) = crafted(v6, false, &vec![i; n]);
                let l4 = hl - 32;
                big[l4 + 1] = i;
                big[l4 + 13] = 0x10 | [0, 8, 0x40, 0x48, 0x80, 0xc9][r.below(6) as usize]; // PSH、ECE、CWR、FIN
                if eth {
                    let kind: [u8; 2] = if v6 { [0x86, 0xdd] } else { [8, 0] };
                    let tag: &[u8] = if r.below(2) == 0 { &[0x81, 0, 0, 5] } else { &[] };
                    big = [&[2, 0, 0, 0, 0, 9, 2, 0, 0, 0, 0, 8], tag, &kind, &big].concat();
                }
                let mut v = vec![];
                split(&mut big, eth, Cut::Tcp(size), usize::MAX, |b| v.push(b[2..].to_vec()));
                // 偶尔丢一段或重复一段。
                let at = r.below(v.len() as u64) as usize;
                match r.below(6) {
                    0 => drop(v.remove(at)),
                    1 => v.insert(at, v[at].clone()),
                    _ => {}
                }
                v.reverse();
                v
            })
            .collect();
        while !runs.iter().all(|v| v.is_empty()) {
            let i = r.below(runs.len() as u64) as usize;
            let Some(p) = runs[i].pop() else { continue };
            from.write(&p);
            want[flow(&p)].push(plain(&p));
            total += 1;
        }
        from.flush();
        let count = |v: &[Vec<Vec<u8>>]| v.iter().map(|v| v.len()).sum::<usize>();
        for _ in 0..200 {
            while to.read(|_| Some(((), usize::MAX)), |_, b| got[flow(&b[2..])].push(plain(&b[2..]))).unwrap() {}
            if count(&got) >= count(&want) {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(count(&got), count(&want), "第 {round} 轮");
        assert!(got == want, "第 {round} 轮");
    }
    let writes = received(&a, "wwg0");
    println!("{total} 段写了 {writes} 次");
    assert!(writes * 3 < total);
}
#[test]
fn kernel_accepts_every_merge() {
    round_trip(Mode::Tun);
}
#[test]
fn kernel_accepts_every_merged_frame() {
    round_trip(Mode::Tap);
}

/// 会被改动的全部系统状态。
fn state(ns: &Ns) -> String {
    ns.sh(
        "ip rule; ip route show table all; ip -o addr; ip link show type tun | grep -o 'mtu [0-9]*'; nft list ruleset; iptables-save | grep -v '^#' | sed 's/\\[.*//'
         cat /proc/sys/net/ipv4/ip_forward /proc/sys/net/ipv4/conf/*/rp_filter; grep . /proc/sys/net/ipv4/conf/*/forwarding /proc/sys/net/ipv4/conf/*/accept_redirects; ls -l /etc/resolv.conf* | sed 's/.* root//'; cat /etc/resolv.conf
         if [ -d /proc/sys/net/ipv6 ]; then ip -6 rule; cat /proc/sys/net/ipv6/conf/*/forwarding /proc/sys/net/ipv6/conf/*/accept_ra; fi; ls /run | grep -v wwg.lock || true",
    )
}
/// 假的物理网络：192.168.2.0/24 直连，默认路由经 192.168.2.1。
fn uplink(ns: &Ns) {
    ns.sh("ip link add phy type veth peer name far && ip addr add 192.168.2.2/24 dev phy && ip link set phy up && ip link set far up && ip route add default via 192.168.2.1");
}
fn via(ns: &Ns, to: &str) -> String {
    let s = ns.sh(&format!("ip route get {to} || true"));
    s.split_whitespace().skip_while(|w| *w != "dev").nth(1).unwrap_or("无").to_string()
}

#[test]
fn routes_and_rules_follow_config() {
    let Some([a]) = hosts::<1>() else { return };
    let v6 = has_v6();
    uplink(&a);
    a.sh("echo 1 > /proc/sys/net/ipv4/conf/phy/rp_filter");
    if v6 {
        a.sh("ip -6 addr add 2001:db8::2/64 dev phy nodad; ip -6 route add default via 2001:db8::1");
    }
    let t = tun(&a, Mode::Tun, 0);
    let clean = state(&a);
    let base = NetConf {
        addrs: vec![p("100.64.0.5"), p("fd00::5")],
        mtu: 1380,
        routes: vec![p("100.64.0.0/10"), p("10.1.0.0/16"), p("192.168.2.0/24"), p("fd00::/48")],
        mark: MARK,
        ..Default::default()
    };
    let (t, h) = host(&a, t, base.clone());
    assert!(a.sh("ip link show wwg0").contains("mtu 1380"));
    assert_eq!([via(&a, "10.1.2.3"), via(&a, "192.168.2.9"), via(&a, "8.8.8.8")], ["wwg0", "phy", "phy"]);
    // 与直连的网段合起来按最长前缀匹配；承载的包即使目的地址在隧道网段里也不进隧道。
    a.sh("ip route add 10.0.0.0/8 via 192.168.2.7; ip addr add 10.1.5.1/24 dev phy");
    let mut h = refresh(&a, h);
    assert_eq!([via(&a, "10.1.2.3"), via(&a, "10.1.5.3"), via(&a, "10.2.0.1")], ["wwg0", "phy", "phy"]);
    assert_eq!(via(&a, &format!("10.1.2.3 mark {MARK}")), "phy");
    a.sh("ip route del 10.0.0.0/8; ip addr del 10.1.5.1/24 dev phy");
    h = refresh(&a, h);
    let split_state = state(&a);

    // 出口：默认走隧道，带标记的除外；直连网段按 lan 决定。
    let exit = |v6, lan| NetConf { exit: Some(Exit { v4: true, v6, lan, ..Default::default() }), ..base.clone() };
    h = apply(&a, h, &exit(true, true));
    assert_eq!([via(&a, "8.8.8.8"), via(&a, "192.168.2.9"), via(&a, "10.1.2.3")], ["wwg0", "phy", "wwg0"]);
    assert_eq!(via(&a, &format!("8.8.8.8 mark {MARK}")), "phy");
    assert_eq!(a.sh("cat /proc/sys/net/ipv4/conf/all/rp_filter"), "2\n");
    if v6 {
        assert_eq!([via(&a, "2606::1"), via(&a, "2001:db8::9")], ["wwg0", "phy"]);
        h = apply(&a, h, &exit(false, true));
        assert!(a.sh("ip -6 route get 2606::1 2>&1 || true").contains("unreachable"));
        assert_eq!([via(&a, "fd00::9"), via(&a, &format!("2606::1 mark {MARK}"))], ["wwg0", "phy"]);
        h = apply(&a, h, &exit(false, false));
        assert_eq!(via(&a, "fd00::9"), "wwg0");
    }
    // 本地的 DHCP 能往 main 表里加任意路由，也能给本机任意的网段：公网的、地址池的，都不能把流量引走。
    let evil = ["0.0.0.0/1", "128.0.0.0/1", "8.8.8.8/32", "100.64.0.9/32", "10.1.2.0/24"].map(|r| format!("route add {r} via 192.168.2.7\n")).concat();
    let near = ["8.8.8.1/8", "100.64.0.2/24"].map(|r| format!("addr add {r} dev phy\n")).concat();
    a.sh(&format!("printf '{evil}{near}' | ip -batch -"));
    h = refresh(&a, h);
    for to in ["8.8.8.8", "8.8.4.4", "1.1.1.1", "200.1.1.1", "100.64.0.9", "100.64.0.77", "10.1.2.3"] {
        assert_eq!(via(&a, to), "wwg0", "{to}");
    }
    a.sh(&format!("printf '{}' | ip -batch -", (evil + &near).replace(" add ", " del ")));
    // 不允许直连时，本机仍要能把包转发到自己负责的网段。
    let c = NetConf { forward: vec![Forward { to: p("192.168.2.0/24"), masquerade: true }], ..exit(true, false) };
    h = apply(&a, h, &c);
    assert_eq!(via(&a, "192.168.2.9"), "phy");
    h = apply(&a, h, &exit(true, false));
    assert_eq!([via(&a, "8.8.8.8"), via(&a, "192.168.2.9"), via(&a, "192.168.2.1")], ["wwg0", "wwg0", "wwg0"]);
    assert_eq!(via(&a, &format!("192.168.2.9 mark {MARK}")), "phy");

    // 换地址时内核会清空网卡上的路由，必须补回来；重复调用不改变任何东西。
    let moved = NetConf { addrs: vec![p("100.64.0.6")], ..exit(true, true) };
    h = apply(&a, h, &moved);
    assert_eq!([via(&a, "8.8.8.8"), via(&a, "10.1.2.3")], ["wwg0", "wwg0"]);
    let once = state(&a);
    h = apply(&a, h, &moved);
    assert_eq!(state(&a), once);
    h = apply(&a, h, &base);
    assert_eq!(state(&a), split_state);

    // 不合理的配置要报错，但其余部分照样生效。
    let bad = NetConf {
        routes: vec![p("0.0.0.0/0"), p("10.9.0.0/16")],
        exit: Some(Exit { v4: true, v6: false, lan: true, ..Default::default() }),
        search: vec!["a\nb".into()],
        mark: 0,
        ..Default::default()
    };
    let (h, e) = a.run(move || {
        let e = h.apply(&bad).unwrap_err().to_string();
        (h, e)
    });
    assert!(["fwmark", "默认路由", "域名"].iter().all(|w| e.contains(w)), "{e}");
    assert_eq!([via(&a, "8.8.8.8"), via(&a, "10.9.0.1")], ["phy", "wwg0"]);

    a.run(move || drop(h));
    let mtu = |s: String| s.replace("mtu 1380", "mtu 1420"); // MTU 属于网卡，不还原
    assert_eq!(mtu(state(&a)), clean);
    close(&a, t);
}

/// 普通成员没有要转发的：没有 nft 时用 iptables 拒绝；两者都没有时，只有本机打开了转发才算问题。
#[test]
fn plain_member_without_nft() {
    let Some([a]) = hosts::<1>() else { return };
    let hide = |c: &str| drop(a.sh(&format!("if p=$(command -v {c}); then mount --bind /dev/null $p; fi")));
    let c = NetConf { addrs: vec![p("100.64.0.5")], ..Default::default() };
    hide("nft");
    a.sh("iptables-save > /run/before");
    let (t, h) = host(&a, tun(&a, Mode::Tun, 0), c.clone());
    let rules = a.sh("iptables-save | grep wwg");
    assert_eq!(rules.lines().skip(1).collect::<Vec<_>>(), ["-A FORWARD -j wwg-wwg0", "-A wwg-wwg0 -o wwg0 -j DROP", "-A wwg-wwg0 -i wwg0 -j DROP"]);
    a.run(move || drop(h));
    assert_eq!(a.sh("iptables-save | grep wwg; true"), "");
    hide("iptables");
    hide("ip6tables");
    let (t, h) = host(&a, t, c);
    a.sh("echo 1 > /proc/sys/net/ipv4/ip_forward");
    a.run(move || {
        let mut h = h;
        assert!(h.refresh().unwrap_err().to_string().contains("nftables"));
    });
    drop(t);
}

fn exit(v4: bool, lan: bool) -> Option<Exit> {
    Some(Exit { v4, v6: false, lan, ..Default::default() })
}
/// 出口不支持 IPv4，或者本机已经没有地址时：IPv4 不能改走原来的网络，承载自己的包却要照常收发，
/// 哪怕系统打开了反向路径检查（多数发行版如此）。
#[test]
fn blocked_family_keeps_carriers() {
    let Some([a, b]) = hosts() else { return };
    a.sh(&format!(
        "ip link add phy type veth peer name far netns {} && ip addr add 192.168.2.2/24 dev phy && ip link set phy up && ip route add default via 192.168.2.1",
        b.tid
    ));
    b.sh("ip addr add 192.168.2.1/24 dev far && ip addr add 198.51.100.9/32 dev lo && ip link set far up");
    let echo = b.run(|| std::net::UdpSocket::bind("198.51.100.9:0").unwrap());
    let to = echo.local_addr().unwrap();
    // 对端先开口，本机没有可用来判断的缓存。
    let heard = |mark: u32| {
        let s = a.run(move || {
            let s = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
            // 安全性：SO_MARK 读取一个 u32。
            assert_eq!(unsafe { libc::setsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_MARK, (&raw const mark).cast(), 4) }, 0);
            s.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
            s
        });
        let mut buf = [0; 8];
        while echo.set_nonblocking(true).is_ok() && echo.recv(&mut buf).is_ok() {}
        echo.set_nonblocking(false).unwrap();
        echo.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
        echo.send_to(b"hi", ("192.168.2.2", s.local_addr().unwrap().port())).unwrap();
        let got = s.recv(&mut buf).is_ok();
        let sent = s.send_to(b"hi", to).is_ok() && echo.recv(&mut buf).is_ok();
        (got, sent)
    };
    assert_eq!(heard(0), (true, true));
    let named = NetConf { addrs: vec![p("100.64.0.5")], routes: vec![p("100.64.0.0/10")], exit: exit(false, true), mark: MARK, ..Default::default() };
    let bare = NetConf { exit: exit(true, true), mark: MARK, ..Default::default() };
    for rp in [0, 1, 2] {
        a.sh(&format!("echo {rp} | tee /proc/sys/net/ipv4/conf/*/rp_filter"));
        let mut it = host(&a, tun(&a, Mode::Tun, 0), named.clone());
        for c in [&named, &bare] {
            it.1 = apply(&a, it.1, c);
            assert_eq!([via(&a, "198.51.100.9"), via(&a, "192.168.2.9")], ["wwg0", "phy"]);
            assert_eq!(heard(MARK), (true, true), "rp_filter={rp} {c:?}");
            assert!(!heard(0).1, "从原来的网卡漏出去了");
        }
        it.1 = apply(&a, it.1, &NetConf { exit: exit(true, false), ..bare.clone() });
        assert_eq!(via(&a, "192.168.2.9"), "wwg0");
        // 明说允许时才走原来的网络。
        it.1 = apply(&a, it.1, &NetConf { fallback: true, ..named.clone() });
        assert_eq!(via(&a, "198.51.100.9"), "phy");
        stop(&a, it);
    }
}

/// 指定了网卡的套接字（systemd-resolved 查询各网卡的 DNS、curl --interface）不受出口影响，查询也不能发给同网段里应答 ARP 的人。
#[test]
fn bound_sockets_use_the_main_table() {
    let Some([a, b, c]) = hosts() else { return };
    // 甲和网关乙、邻居丙接在同一个网桥上；丙替所有地址应答 ARP。
    a.sh(&format!(
        "ip link add phy type veth peer name far netns {b} && ip addr add 192.168.2.2/24 dev phy && ip link set phy up && ip route add default via 192.168.2.1",
        b = b.tid
    ));
    b.sh(&format!(
        "ip link add lan type bridge && ip link add p type veth peer name eth netns {c} && ip link set far master lan && ip link set p master lan
         ip link set far up && ip link set p up && ip link set lan up && ip addr add 192.168.2.1/24 dev lan && ip addr add 198.51.100.9/32 dev lo
         echo 1 > /proc/sys/net/ipv4/conf/lan/arp_ignore",
        c = c.tid
    ));
    c.sh("ip link set eth up && ip addr add 192.168.2.7/24 dev eth && ip addr add 198.51.100.9/32 dev lo && echo 1 > /proc/sys/net/ipv4/conf/eth/proxy_arp");
    // 网桥要等内核通知（最多一秒）才启用刚接上的口。
    b.sh("until [ $(ip link show master lan | grep -c 'state UP') = 2 ]; do sleep 0.02; done");
    let [good, evil] = [&b, &c].map(|n| {
        n.run(|| {
            let s = std::net::UdpSocket::bind("198.51.100.9:5353").unwrap();
            s.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
            s
        })
    });
    let conf = NetConf { addrs: vec![p("100.64.0.5")], exit: exit(true, true), exits: vec![p("198.51.100.0/24")], mark: MARK, ..Default::default() };
    let clean = state(&a);
    let it = host(&a, tun(&a, Mode::Tun, 0), conf);
    assert_eq!(via(&a, "198.51.100.9"), "wwg0");
    for unicast_if in [false, true] {
        a.run(move || {
            let s = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
            // 安全性：参数都是有效的内存和长度。
            let r = unsafe {
                if unicast_if {
                    let i = libc::if_nametoindex(c"phy".as_ptr()).to_be();
                    libc::setsockopt(s.as_raw_fd(), libc::IPPROTO_IP, libc::IP_UNICAST_IF, (&raw const i).cast(), 4)
                } else {
                    libc::setsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_BINDTODEVICE, c"phy".as_ptr().cast(), 4)
                }
            };
            assert_eq!(r, 0);
            s.send_to(b"hi", "198.51.100.9:5353").unwrap();
        });
        let mut buf = [0; 8];
        assert!(good.recv(&mut buf).is_ok(), "网关没有收到");
        assert!(evil.recv(&mut buf).is_err(), "交给了邻居");
    }
    stop(&a, it);
    assert_eq!(state(&a), clean);
}

/// 普通成员上的容器：发布的端口能从隧道访问，容器也能访问隧道；外面的邻居仍然进不来，除非明说允许。
fn containers(iptables: bool) {
    let Some([a, b, c, d]) = hosts() else { return };
    if iptables {
        b.sh("mount --bind /dev/null $(command -v nft)");
    }
    // 乙：docker0 上有容器丙，外面接着邻居丁。
    b.sh(&format!(
        "ip link add docker0 type bridge && ip addr add 172.17.0.1/16 dev docker0 && ip link set docker0 up
         ip link add v type veth peer name eth0 netns {} && ip link set v master docker0 up
         ip link add phy type veth peer name far netns {} && ip addr add 192.168.2.2/24 dev phy && ip link set phy up
         echo 1 > /proc/sys/net/ipv4/ip_forward
         iptables -t nat -A PREROUTING ! -i docker0 -p tcp --dport 8080 -m addrtype --dst-type LOCAL -j DNAT --to 172.17.0.2:80
         iptables -t nat -A POSTROUTING -s 172.17.0.0/16 ! -o docker0 -j MASQUERADE",
        c.tid, d.tid
    ));
    c.sh("ip addr add 172.17.0.2/16 dev eth0 && ip link set eth0 up && ip route add default via 172.17.0.1");
    d.sh("ip addr add 192.168.2.7/24 dev far && ip link set far up && ip route add 100.64.0.0/10 via 192.168.2.2");
    let web = c.run(|| TcpListener::bind("0.0.0.0:80").unwrap());
    let api = a.run(|| TcpListener::bind("0.0.0.0:81").unwrap());
    let member = |i: u8| NetConf { addrs: vec![p(&format!("100.64.0.{i}"))], routes: vec![p("100.64.0.0/10")], mark: MARK, ..Default::default() };
    let open = |from: &Ns, to: &str| {
        let to = to.parse().unwrap();
        from.run(move || TcpStream::connect_timeout(&to, Duration::from_millis(400)).is_ok())
    };
    // 系统刚启动、还没有连接被跟踪时，先有一个经过地址转换的连接。
    assert!(open(&d, "192.168.2.2:8080"));
    let (ta, _ha) = host(&a, tun(&a, Mode::Tun, 0), member(1));
    let (tb, hb) = host(&b, tun(&b, Mode::Tun, 0), member(2));
    let w = Wire::new(ta, tb, 1420);
    a.sh("ip route add 192.168.2.0/24 dev wwg0");
    assert!(open(&a, "100.64.0.2:8080"), "容器发布的端口");
    assert!(web.accept().is_ok());
    assert!(open(&c, "100.64.0.1:81"), "容器访问隧道");
    assert!(!open(&d, "100.64.0.1:81"), "邻居不能进隧道");
    assert!(!open(&a, "172.17.0.2:80") && !open(&a, "192.168.2.7:22"), "没有获准的网段");
    // 明说允许的来源。
    let hb = apply(&b, hb, &NetConf { inward: vec![p("192.168.2.0/24")], ..member(2) });
    assert!(open(&d, "100.64.0.1:81"));
    let hb = apply(&b, hb, &member(2));
    assert!(!open(&d, "100.64.0.1:81"));
    // 网桥接上了通往外面的网卡，就不再算是本机的。
    b.sh("ip link add o type vxlan id 5 dstport 4789 dev phy && ip link set o master docker0");
    let _hb = refresh(&b, hb);
    assert!(!open(&c, "100.64.0.1:81"));
    drop(api);
    w.finish();
}
#[test]
fn containers_with_nft() {
    containers(false);
}
#[test]
fn containers_with_iptables() {
    containers(true);
}

/// 更新规则之后，跳转仍要排在别的程序后来插入的规则前面。
#[test]
fn iptables_jump_stays_first() {
    let Some([a]) = hosts::<1>() else { return };
    a.sh("iptables -P FORWARD DROP");
    let conf = |to: &str| NetConf { addrs: vec![p("100.64.0.5")], forward: vec![Forward { to: p(to), masquerade: true }], ..Default::default() };
    let (_t, h) = host(&a, tun(&a, Mode::Tun, 0), conf("10.1.0.0/16"));
    a.sh("iptables -I FORWARD -s 203.0.113.1 -j DROP");
    let _h = apply(&a, h, &conf("10.2.0.0/16"));
    assert_eq!(a.sh("iptables -S FORWARD"), "-P FORWARD DROP\n-A FORWARD -j wwg-wwg0\n-A FORWARD -s 203.0.113.1/32 -j DROP\n");
}

/// 甲经隧道以乙为出口，访问只有乙能到达的丙。
fn exit_node(iptables: bool) {
    let Some([a, b, c]) = hosts() else { return };
    uplink(&a);
    b.sh(&format!("ip link add lan type veth peer name eth netns {} && ip addr add 198.51.100.1/24 dev lan && ip link set lan up", c.tid));
    c.sh("ip addr add 198.51.100.2/24 dev eth && ip link set eth up");
    if iptables {
        b.sh("iptables -P FORWARD DROP"); // Docker 就是这样做的
    }
    let before = state(&b);
    let ca = NetConf {
        addrs: vec![p("100.64.0.1")],
        mtu: 1500,
        exit: Some(Exit { v4: true, v6: false, lan: true, ..Default::default() }),
        mark: MARK,
        ..Default::default()
    };
    let cb = NetConf {
        addrs: vec![p("100.64.0.2")],
        routes: vec![p("100.64.0.0/10")],
        forward: vec![Forward { to: p("198.51.100.0/24"), masquerade: true }],
        mark: MARK,
        ..Default::default()
    };
    let (ta, ha) = host(&a, tun(&a, Mode::Tun, 0), ca);
    let (tb, hb) = host(&b, tun(&b, Mode::Tun, 0), cb.clone());
    let w = Wire::new(ta, tb, 1420);
    assert_eq!(b.sh("cat /proc/sys/net/ipv4/ip_forward"), "1\n");
    // 甲的网卡 MTU 是 1500，乙必须把丙的 SYN-ACK 里的 MSS 收紧到自己的 1420 以内。必须最先做：传过大包之后，丙已经学到了路径 MTU。
    let l = c.run(|| TcpListener::bind("0.0.0.0:0").unwrap());
    let port = l.local_addr().unwrap().port();
    let s = a.run(move || TcpStream::connect(("198.51.100.2", port)).unwrap());
    let (mut mss, mut n) = (0i32, 4);
    // 安全性：TCP_MAXSEG 写入一个 int。
    unsafe { libc::getsockopt(s.as_raw_fd(), libc::IPPROTO_TCP, libc::TCP_MAXSEG, (&raw mut mss).cast(), &mut n) };
    assert!((1300..=1380).contains(&mss), "MSS {mss}");
    assert_eq!(transfer(&a, &c, "198.51.100.2", 20_000_000), "198.51.100.1", "来源地址没有伪装");
    // 没有声明过的网段不转发，哪怕来回的路由都通。
    c.sh("ip route add 100.64.0.0/10 via 198.51.100.1; ip addr add 203.0.113.2/32 dev eth; ip addr add 10.66.0.2/32 dev eth; ip addr add 169.254.169.254/32 dev eth");
    b.sh("for i in 203.0.113.2 10.66.0.2 169.254.169.254; do ip route add $i via 198.51.100.2; done");
    let open = |from: &Ns, to: &str| {
        let to = to.parse().unwrap();
        from.run(move || match TcpStream::connect_timeout(&to, Duration::from_millis(300)) {
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => false,
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => true,
            r => panic!("{to} {r:?}"),
        })
    };
    assert!(!open(&a, "203.0.113.2:9"));
    // 丙把乙当网关，也不能主动连进隧道：甲信任出口送来的任何来源。
    assert!(!open(&c, "100.64.0.1:9"));
    // 作为出口：去往公网的都转发，乙所在的内网、直连的网段、云主机的元数据地址不算。
    let any = NetConf { forward: vec![Forward { to: p("0.0.0.0/0"), masquerade: true }], ..cb.clone() };
    let hb = apply(&b, hb, &any);
    assert_eq!(transfer(&a, &c, "203.0.113.2", 1_000_000), "198.51.100.1");
    for to in ["198.51.100.2:9", "10.66.0.2:9", "169.254.169.254:9"] {
        assert!(!open(&a, to), "{to}");
    }
    assert!(!open(&c, "100.64.0.1:9"));
    // 单独批准过的内网照样放行。
    let mut both = any.clone();
    both.forward.push(Forward { to: p("10.66.0.0/16"), masquerade: true });
    let hb = apply(&b, hb, &both);
    assert!(open(&a, "10.66.0.2:9") && !open(&a, "198.51.100.2:9"));
    // 新接上的网段也不能到。
    b.sh("ip addr add 203.0.113.1/24 dev lan");
    let hb = refresh(&b, hb);
    assert!(!open(&a, "203.0.113.2:9"));
    b.sh("ip addr del 203.0.113.1/24 dev lan");
    let hb = refresh(&b, hb);
    assert!(open(&a, "203.0.113.2:9"));

    // 规则被别的程序清掉之后，下次检查时补回来。
    b.sh(if iptables { "iptables -F; iptables -t nat -F; iptables -t mangle -F" } else { "nft flush ruleset" });
    std::thread::sleep(Duration::from_millis(3100));
    let hb = refresh(&b, hb);
    assert!(open(&a, "10.66.0.2:9") && !open(&a, "198.51.100.2:9"));

    // 什么都没有获准时，两个方向都不转发，也不让内核跟踪连接。
    let hb = apply(&b, hb, &NetConf { forward: vec![], ..cb.clone() });
    b.sh("echo 1 > /proc/sys/net/ipv4/ip_forward");
    assert!(!open(&a, "203.0.113.2:9") && !open(&c, "100.64.0.1:9"));
    let left = state(&b);
    assert!(left.contains("wwg-wwg0") && !left.contains("ct state") && !left.contains("conntrack") && !left.contains("masquerade"), "{left}");
    b.sh("echo 0 > /proc/sys/net/ipv4/ip_forward; for i in 203.0.113.2 10.66.0.2 169.254.169.254; do ip route del $i; done");
    // 不伪装时，丙看到的是甲的隧道地址。
    let hb = apply(&b, hb, &NetConf { forward: vec![Forward { to: p("198.51.100.0/24"), masquerade: false }], ..cb.clone() });
    assert_eq!(transfer(&a, &c, "198.51.100.2", 1_000_000), "100.64.0.1");

    // 网段重叠时以更具体的为准，与书写的先后无关。
    let mut to = vec![Forward { to: p("0.0.0.0/0"), masquerade: true }, Forward { to: p("198.51.100.0/24"), masquerade: false }];
    let mut hb = hb;
    for _ in 0..2 {
        hb = apply(&b, hb, &NetConf { forward: to.clone(), ..cb.clone() });
        assert_eq!(transfer(&a, &c, "198.51.100.2", 100_000), "100.64.0.1", "{to:?}");
        to.reverse();
    }

    let rules = state(&b);
    assert!(if iptables { rules.contains(":wwg-wwg0") && !rules.contains("table ip wwg-wwg0") } else { rules.contains("table ip wwg-wwg0") });
    let [ta, tb] = w.finish();
    stop(&b, (tb, hb));
    stop(&a, (ta, ha));
    let after = state(&b);
    // 装过规则后，iptables 自己的空表会留下来。
    let empty = |s: &str| {
        s.lines()
            .filter(|l| {
                !iptables
                    || !(l.contains("chain")
                        || l.contains("type ")
                        || l.contains("table ip ")
                        || l.starts_with([':', '*', '}', '\t', '#'])
                        || *l == "COMMIT"
                        || l.is_empty())
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    assert_eq!(empty(&after), empty(&before));
}
#[test]
fn exit_node_with_nft() {
    exit_node(false);
}
#[test]
fn exit_node_with_iptables() {
    exit_node(true);
}

/// 乙把自己网卡上的一个公网地址借给甲：外面的丙看到的来源就是它，主动连过来也直接到甲；乙自己不受影响，归还或崩溃之后复原。
fn lent_address(iptables: bool) {
    let Some([a, b, c]) = hosts() else { return };
    uplink(&a);
    // 借出的正好是主地址，乙平时用的反而是附加的那个；乙上还有别的用途的地址伪装。
    b.sh(&format!(
        "ip link add lan type veth peer name eth netns {} && ip addr add 11.2.3.10/24 dev lan && ip addr add 11.2.3.5/24 dev lan && ip link set lan up
         ip route add default via 11.2.3.1 src 11.2.3.5 && ip addr add 192.168.7.1/24 dev lan
         iptables -t nat -A POSTROUTING -o lan -j MASQUERADE",
        c.tid
    ));
    c.sh("ip addr add 11.2.3.1/24 dev eth && ip addr add 11.9.9.9/32 dev lo && ip addr add 192.168.7.7/24 dev eth && ip link set eth up && ip route add 11.2.3.77 dev eth");
    if iptables {
        b.sh("iptables -P FORWARD DROP");
    }
    let before = state(&b);
    let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
    let base = |i: u8| NetConf { addrs: vec![p(&format!("100.64.0.{i}"))], routes: vec![p("100.64.0.0/10")], mark: MARK, ..Default::default() };
    // 11.2.3.77 没有配在乙的网卡上。
    let lend = NetConf { lend: vec![ip("11.2.3.10"), ip("11.2.3.77")], ..base(2) };
    let borrow = |exit| NetConf { borrow: vec![ip("11.2.3.10"), ip("11.2.3.77")], exit, ..base(1) };
    let (ta, ha) = host(&a, tun(&a, Mode::Tun, 0), borrow(None));
    let (tb, hb) = host(&b, tun(&b, Mode::Tun, 0), lend.clone());
    let w = Wire::new(ta, tb, 1420);
    // 从 from 连到 to，返回对方看到的来源；连不上时为空。
    let dial = |x: &Ns, from: &str, y: &Ns, to: &str| {
        let l = y.run(|| TcpListener::bind("0.0.0.0:0").unwrap());
        let (from, to) = (from.to_string(), format!("{to}:{}", l.local_addr().unwrap().port()));
        // bind 之后再连，标准库没有，借用 python。
        let ok = x.run(move || {
            let code = "import socket,sys; socket.create_connection((sys.argv[2].split(':')[0], int(sys.argv[2].split(':')[1])), 2, (sys.argv[1], 0)).close()";
            Command::new("python3").args(["-I", "-c", code, &from, &to]).output().unwrap().status.success()
        });
        l.set_nonblocking(true).unwrap();
        l.accept().ok().filter(|_| ok).map(|x| x.1.ip().to_string())
    };
    let some = |s: &str| Some(s.to_string());
    for mine in ["11.2.3.10", "11.2.3.77"] {
        assert_eq!(dial(&c, "11.9.9.9", &a, mine), some("11.9.9.9"), "外面主动连到 {mine}");
        assert_eq!(dial(&a, mine, &c, "11.9.9.9"), some(mine), "以 {mine} 出去");
        assert_eq!(dial(&a, mine, &c, "11.2.3.1"), some(mine), "同一网段的邻居也是公网");
        assert_eq!(dial(&a, mine, &c, "192.168.7.7"), None, "乙所在的内网没有获准");
    }
    assert_eq!(dial(&a, "0.0.0.0", &b, "100.64.0.2"), some("100.64.0.1"), "网络内部仍用隧道地址");
    assert_eq!(via(&a, "11.9.9.9"), "phy", "没有用全局出口时不影响其余流量");
    // 乙自己照常上网。那条伪装规则会把来源换成网卡的主地址，也就是借出的那个，与借出之前一样。
    assert_eq!(dial(&b, "11.2.3.5", &c, "11.9.9.9"), some("11.2.3.10"));
    assert_eq!(dial(&c, "11.9.9.9", &b, "11.2.3.5"), some("11.9.9.9"));
    // 用全局出口时，默认就以借来的地址为来源。
    let ha = apply(&a, ha, &borrow(Some(Exit { v4: true, from: [Some(ip("11.2.3.10")), None], ..Default::default() })));
    assert_eq!(dial(&a, "0.0.0.0", &c, "11.9.9.9"), some("11.2.3.10"));
    assert_eq!(dial(&a, "0.0.0.0", &b, "100.64.0.2"), some("100.64.0.1"));
    // 网卡重新启用之后，内核补回了“属于本机”的路由。
    b.sh("ip link set lan down && ip link set lan up && ip route add default via 11.2.3.1 src 11.2.3.5");
    let hb = refresh(&b, hb);
    assert_eq!(dial(&c, "11.9.9.9", &a, "11.2.3.10"), some("11.9.9.9"));
    // 归还一个，另一个照旧。
    let hb = apply(&b, hb, &NetConf { lend: vec![ip("11.2.3.77")], ..base(2) });
    assert_eq!(dial(&c, "11.9.9.9", &b, "11.2.3.10"), some("11.9.9.9"));
    assert_eq!(dial(&c, "11.9.9.9", &a, "11.2.3.77"), some("11.9.9.9"));
    let hb = apply(&b, hb, &lend);
    assert_eq!(dial(&c, "11.9.9.9", &a, "11.2.3.10"), some("11.9.9.9"));
    // 崩溃之后重新启动，或者正常退出，都恢复原样。
    let [ta, tb] = w.finish();
    let own = |s: &str| {
        s.lines()
            .filter(|l| l.starts_with("local ") || l.contains(" proxy ") || l.contains(" lan "))
            .map(str::to_string)
            .collect::<std::collections::BTreeSet<_>>()
    };
    crash(&b, (tb, hb));
    assert_ne!(own(&state(&b)), own(&before));
    let hb = host(&b, tun(&b, Mode::Tun, 0), lend);
    stop(&b, hb);
    assert_eq!(own(&state(&b)), own(&before));
    assert_eq!(b.sh("ip neigh show proxy; ls /run/*.lend 2>/dev/null || true"), "");
    assert_eq!(dial(&c, "11.9.9.9", &b, "11.2.3.10"), some("11.9.9.9"));
    stop(&a, (ta, ha));
}
#[test]
fn lent_address_with_nft() {
    lent_address(false);
}
#[test]
fn lent_address_with_iptables() {
    lent_address(true);
}

#[test]
fn dns_is_restored() {
    let Some([a]) = hosts::<1>() else { return };
    let set =
        |dns: &str, search: &[&str]| NetConf { dns: vec![dns.parse().unwrap()], search: search.iter().map(|s| s.to_string()).collect(), ..Default::default() };
    let conf = |a: &Ns| a.sh("grep -v '^#' /etc/resolv.conf; true");
    // 普通文件、符号链接、没有文件。
    for prepare in [
        "printf 'nameserver 192.0.2.53\\n' > /etc/resolv.conf",
        "echo nameserver 192.0.2.53 > /run/x; ln -sf /run/x /etc/resolv.conf",
        "rm /etc/resolv.conf; touch /etc/x",
    ] {
        a.sh(prepare);
        let before = a.sh("ls -l /etc | grep resolv; cat /etc/resolv.conf; true");
        let (t, h) = host(&a, tun(&a, Mode::Tun, 0), set("100.64.0.53", &[]));
        assert_eq!(conf(&a), "nameserver 100.64.0.53\n");
        let h = apply(&a, h, &set("100.64.0.54", &["corp.example", "lan"]));
        let old = if prepare.starts_with("rm") { "" } else { "nameserver 192.0.2.53\n" };
        assert_eq!(conf(&a), format!("nameserver 100.64.0.54\nsearch corp.example lan\n{old}"));
        // 被别的程序改回去之后，再次 apply 会重新写入。
        a.sh("echo nameserver 192.0.2.99 > /etc/new; mv /etc/new /etc/resolv.conf");
        let h = apply(&a, h, &set("100.64.0.54", &[]));
        assert_eq!(conf(&a), "nameserver 100.64.0.54\n");
        a.run(move || drop(h));
        assert_eq!(conf(&a), "nameserver 192.0.2.99\n");
        a.sh(prepare);

        // 崩溃后由下次启动还原。
        crash(&a, host(&a, t, set("100.64.0.53", &[])));
        restart(&a, "wwg0");
        assert_eq!(a.sh("ls -l /etc | grep resolv; cat /etc/resolv.conf; true"), before);
    }
    // 绑定挂载的文件（容器里常见）不能换掉，只能改内容。
    a.sh("echo nameserver 192.0.2.53 > /run/y; touch /etc/resolv.conf; mount --bind /run/y /etc/resolv.conf");
    let (t, h) = host(&a, tun(&a, Mode::Tun, 0), set("100.64.0.53", &[]));
    assert_eq!(conf(&a), "nameserver 100.64.0.53\n");
    a.run(move || drop(h));
    assert_eq!(a.sh("cat /etc/resolv.conf; ls /etc | grep resolv.conf"), "nameserver 192.0.2.53\nresolv.conf\n");

    // systemd-resolved：用假的 resolvectl 核对命令，真实行为没有测试。
    a.sh("umount /etc/resolv.conf; echo nameserver 127.0.0.53 > /etc/resolv.conf; mkdir -p /run/systemd/resolve; mount -t tmpfs none /usr/local/bin
          printf '#!/bin/sh\\necho \"$@\" >> /run/log\\n' > /usr/local/bin/resolvectl; chmod +x /usr/local/bin/resolvectl");
    let (t, h) = host(&a, t, set("100.64.0.53", &["corp.example"]));
    let h = apply(&a, h, &set("100.64.0.53", &["corp.example"]));
    let h = apply(&a, h, &set("100.64.0.53", &[]));
    a.run(move || drop(h));
    let n = t.name();
    let want =
        format!("dns {n} 100.64.0.53\ndomain {n} corp.example\ndefault-route {n} no\ndns {n} 100.64.0.53\ndomain {n} ~.\ndefault-route {n} yes\nrevert {n}\n");
    assert_eq!(a.sh("cat /run/log"), want);
    assert_eq!(conf(&a), "nameserver 127.0.0.53\n");
}

#[test]
fn crash_leftovers_are_cleaned() {
    let Some([a]) = hosts::<1>() else { return };
    uplink(&a);
    a.sh("echo 1 > /proc/sys/net/ipv4/conf/phy/rp_filter");
    let clean = state(&a);
    let c = NetConf {
        addrs: vec![p("100.64.0.5")],
        exit: Some(Exit { v4: true, v6: false, lan: false, ..Default::default() }),
        forward: vec![Forward { to: p("192.168.2.0/24"), masquerade: true }],
        mark: MARK,
        ..Default::default()
    };
    crash(&a, host(&a, tun(&a, Mode::Tun, 0), c.clone()));
    // 崩溃后、重启前，去往公网的仍要阻断，本机负责的网段照常；承载的包不受影响。
    assert_eq!([via(&a, "8.8.8.8"), via(&a, "192.168.2.9"), via(&a, &format!("8.8.8.8 mark {MARK}"))], ["无", "phy", "phy"]);
    let dirty = state(&a);
    assert!(dirty.contains("0x5757") && dirty.contains("throw 192.168.2.0/24") && dirty.contains("wwg-wwg0"), "{dirty}");
    // 重新启动：建立 Host 时阻断仍在，第一次 apply 之后换成新的。
    let t = tun(&a, Mode::Tun, 0);
    let (t, h) = a.run(move || {
        let h = Host::new(&t).unwrap();
        (t, h)
    });
    assert_eq!(via(&a, "8.8.8.8"), "无");
    let h = apply(&a, h, &c);
    assert_eq!(via(&a, "8.8.8.8"), "wwg0");
    let fresh = a.sh("ip rule; ip route show table all | grep -v phy");
    stop(&a, (t, h));
    assert_eq!(state(&a), clean);
    let it = host(&a, tun(&a, Mode::Tun, 0), c.clone());
    assert_eq!(a.sh("ip rule; ip route show table all | grep -v phy").lines().count(), fresh.lines().count());

    // panic 退出与崩溃一样，不能把保护撤掉。
    let (t, h) = it;
    a.run(move || {
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _h = h;
            panic!("测试用");
        }));
        assert!(r.is_err());
    });
    close(&a, t);
    assert_eq!(via(&a, "8.8.8.8"), "无");
    restart(&a, "wwg0");
    assert_eq!(state(&a), clean);

    a.sh("iptables -P FORWARD DROP");
    crash(&a, host(&a, tun(&a, Mode::Tun, 0), c));
    assert!(a.sh("iptables-save").contains(":wwg-wwg0"));
    restart(&a, "wwg0");
    assert!(!a.sh("iptables-save").contains("wwg"));
}

/// systemd-networkd 启动时会删掉不是它配置的规则和路由，要能发现并补回来。
#[test]
fn flushed_rules_come_back() {
    let Some([a]) = hosts::<1>() else { return };
    uplink(&a);
    let c =
        NetConf { addrs: vec![p("100.64.0.5")], routes: vec![p("100.64.0.0/10"), p("10.1.0.0/16")], exit: exit(true, true), mark: MARK, ..Default::default() };
    let (tx, rx) = channel();
    a.run(move || wwg_tun::on_change(move || _ = tx.send(())).unwrap());
    let (_t, h) = host(&a, tun(&a, Mode::Tun, 0), c);
    let good = state(&a);
    std::thread::sleep(Duration::from_millis(100));
    while rx.try_recv().is_ok() {}
    a.sh("ip rule | grep 'proto 87' | while IFS=: read n _; do ip rule del pref $n; done; ip route flush table all proto 87");
    assert_eq!(via(&a, "8.8.8.8"), "phy");
    rx.recv_timeout(Duration::from_secs(5)).expect("应当收到通知");
    let h = refresh(&a, h);
    assert_eq!(state(&a), good);
    // 只丢了路由，规则还在。
    a.sh("ip link set wwg0 down; ip link set wwg0 up");
    assert_eq!(via(&a, "8.8.8.8"), "无");
    let _h = refresh(&a, h);
    assert_eq!(state(&a), good);
}

/// 换掉同一网段里先加的地址时，内核会把后加的一起删掉。
#[test]
fn addresses_in_one_subnet() {
    let Some([a]) = hosts::<1>() else { return };
    let conf = |ips: &[&str]| NetConf { addrs: ips.iter().map(|i| Prefix { addr: i.parse().unwrap(), len: 24 }).collect(), ..Default::default() };
    a.sh("echo 0 > /proc/sys/net/ipv4/conf/default/promote_secondaries");
    let (_t, h) = host(&a, tun(&a, Mode::Tap, 1), conf(&["10.78.0.1", "10.78.0.2", "10.78.0.3"]));
    let _h = apply(&a, h, &conf(&["10.78.0.2", "10.78.0.3"]));
    let s = a.sh("ip -o -4 addr show dev wwg0");
    assert!(!s.contains("10.78.0.1/") && s.contains("10.78.0.2/") && s.contains("10.78.0.3/"), "{s}");
}

/// 写 ip_forward 会连带改掉其他开关，也要一并还原。
#[test]
fn forwarding_side_effects_are_restored() {
    let Some([a]) = hosts::<1>() else { return };
    uplink(&a);
    a.sh("echo 0 > /proc/sys/net/ipv4/conf/all/accept_redirects; echo 1 > /proc/sys/net/ipv4/conf/phy/forwarding");
    let conf = NetConf { forward: vec![Forward { to: p("192.168.2.0/24"), masquerade: true }], ..Default::default() };
    let t = tun(&a, Mode::Tun, 0);
    let clean = state(&a);
    let (t, h) = host(&a, t, conf.clone());
    assert_eq!(a.sh("cat /proc/sys/net/ipv4/ip_forward"), "1\n");
    a.run(move || drop(h));
    assert_eq!(state(&a), clean);
    // 没有还原就在同一张网卡上重来。
    let (t, h) = host(&a, t, NetConf { routes: vec![p("10.1.0.0/16")], ..conf });
    std::mem::forget(h);
    let (t, h) = host(&a, t, NetConf::default());
    assert_eq!(state(&a), clean);
    stop(&a, (t, h));
}

/// 本程序打开转发之后才启动的 Docker 等也靠它，退出时不能关掉。
#[test]
fn forwarding_stays_on_for_others() {
    let Some([a]) = hosts::<1>() else { return };
    let conf = NetConf { forward: vec![Forward { to: p("192.168.2.0/24"), masquerade: true }], ..Default::default() };
    let forwarding = |a: &Ns| a.sh("cat /proc/sys/net/ipv4/ip_forward");
    a.sh("rm -rf /etc/sysctl.d /etc/sysctl.conf; mkdir /etc/sysctl.d");
    for (begin, end, want) in [
        ("true", "true", "0\n"),
        ("ip link add docker0 type bridge", "ip link del docker0", "1\n"),
        ("echo ' net/ipv4/ip_forward = 1' > /etc/sysctl.d/x.conf", "rm /etc/sysctl.d/x.conf", "1\n"),
        ("echo '#net.ipv4.ip_forward=1' > /etc/sysctl.d/x.conf", "rm /etc/sysctl.d/x.conf", "0\n"),
    ] {
        a.sh("echo 0 > /proc/sys/net/ipv4/ip_forward");
        let it = host(&a, tun(&a, Mode::Tun, 0), conf.clone());
        assert_eq!(forwarding(&a), "1\n");
        a.sh(begin);
        stop(&a, it);
        assert_eq!(forwarding(&a), want, "{begin}");
        a.sh(end);
    }
}

/// 普通用户能打开 /run，锁住它不能让本程序停下；真有别的实例占着锁时，等一小会儿就先做别的。
#[test]
fn lock_cannot_stall() {
    let Some([a]) = hosts::<1>() else { return };
    a.sh("echo nameserver 192.0.2.53 > /etc/resolv.conf");
    let c = NetConf { addrs: vec![p("100.64.0.5")], routes: vec![p("100.64.0.0/10")], dns: vec!["100.64.0.53".parse().unwrap()], ..Default::default() };
    let t = tun(&a, Mode::Tun, 0);
    let (done, wait) = channel();
    let held = a.run(|| {
        let f = std::fs::File::open("/run").unwrap();
        f.lock().unwrap();
        f
    });
    let c1 = c.clone();
    a.jobs
        .send(Box::new(move || {
            let mut h = Host::new(&t).unwrap();
            h.apply(&c1).unwrap();
            let _ = done.send((t, h));
        }))
        .unwrap();
    let (t, mut h) = wait.recv_timeout(Duration::from_secs(10)).expect("被普通用户的锁挡住了");
    drop(held);
    assert_eq!(a.sh("stat -c '%a %u' /run/wwg.lock"), "600 0\n");

    let held = a.run(|| {
        let f = std::fs::File::open("/run/wwg.lock").unwrap();
        f.lock().unwrap();
        f
    });
    let (took, e);
    (h, took, e) = a.run(move || {
        let t = std::time::Instant::now();
        let e = h.apply(&NetConf { addrs: vec![p("100.64.0.6")], dns: vec!["100.64.0.54".parse().unwrap()], ..c }).unwrap_err().to_string();
        (h, t.elapsed(), e)
    });
    assert!(took < Duration::from_secs(1) && e.contains("wwg.lock"), "{took:?} {e}");
    assert!(a.sh("ip addr show wwg0").contains("100.64.0.6"));
    assert!(a.sh("cat /etc/resolv.conf").contains("nameserver 100.64.0.53"));
    drop(held);
    h = refresh(&a, h);
    assert!(a.sh("cat /etc/resolv.conf").contains("nameserver 100.64.0.54"));
    stop(&a, (t, h));
    assert_eq!(a.sh("cat /etc/resolv.conf"), "nameserver 192.0.2.53\n");
}

/// 同一台主机上的两个实例互不影响，全部退出后完全还原。
#[test]
fn two_instances() {
    let Some([a]) = hosts::<1>() else { return };
    uplink(&a);
    a.sh(
        "echo 1 > /proc/sys/net/ipv4/conf/phy/rp_filter; echo 0 > /proc/sys/net/ipv4/conf/all/accept_redirects; echo nameserver 192.0.2.53 > /etc/resolv.conf",
    );
    let clean = state(&a);
    let first = NetConf {
        addrs: vec![p("100.64.0.1")],
        exit: Some(Exit { v4: true, v6: true, lan: true, ..Default::default() }),
        dns: vec!["100.64.0.53".parse().unwrap()],
        forward: vec![Forward { to: p("192.168.2.0/24"), masquerade: true }],
        mark: MARK,
        ..Default::default()
    };
    let second =
        NetConf { addrs: vec![p("100.96.0.1")], routes: vec![p("100.96.0.0/16")], dns: vec!["100.96.0.53".parse().unwrap()], exit: None, ..first.clone() };
    let sys = "cat /proc/sys/net/ipv4/ip_forward /proc/sys/net/ipv4/conf/all/rp_filter";
    for (order, crashed) in [([0, 1], false), ([1, 0], false), ([0, 1], true), ([1, 0], true)] {
        let conf = [first.clone(), NetConf { exit: first.exit, ..second.clone() }];
        let mut live: Vec<Option<(Tun, Host)>> = conf.iter().map(|c| Some(host(&a, tun(&a, Mode::Tun, 0), c.clone()))).collect();
        // 甲是出口，乙的网段仍归乙。
        let (t, h) = live[1].take().unwrap();
        live[1] = Some((t, apply(&a, h, &second)));
        assert_eq!([via(&a, "8.8.8.8"), via(&a, "100.96.0.9"), via(&a, "192.168.2.9")], ["wwg0", "wwg1", "phy"]);
        let (t, h) = live[1].take().unwrap();
        live[1] = Some((t, apply(&a, h, &conf[1])));

        for (i, n) in order.into_iter().enumerate() {
            let it = live[n].take().unwrap();
            if crashed {
                crash(&a, it);
                restart(&a, &format!("wwg{n}"));
            } else {
                stop(&a, it);
            }
            if i == 0 {
                let rest = 1 - n;
                assert_eq!(a.sh(sys), "1\n2\n", "先退出 {n}：还在运行的实例失去了转发或 rp_filter");
                assert_eq!(via(&a, "8.8.8.8"), format!("wwg{rest}"));
                assert!(a.sh("cat /etc/resolv.conf").contains(["nameserver 100.64.0.53", "nameserver 100.96.0.53"][rest]));
            }
        }
        assert_eq!(state(&a), clean, "{order:?} {crashed}");
    }
    let both = |a: &Ns| [&first, &second].map(|c| host(a, tun(a, Mode::Tun, 0), c.clone()));
    // 两个都崩溃，再启动一个别的。
    both(&a).into_iter().for_each(|it| crash(&a, it));
    restart(&a, "other");
    assert_eq!(state(&a), clean);
    // 一个崩溃后，另一个正常退出时不能指望它来还原。
    let [one, two] = both(&a);
    crash(&a, two);
    stop(&a, one);
    assert_eq!(a.sh(sys), "0\n0\n");
    restart(&a, "other");
    assert_eq!(state(&a), clean);
    // 原来就没有 resolv.conf。
    a.sh("rm /etc/resolv.conf");
    let clean = state(&a);
    both(&a).into_iter().for_each(|it| stop(&a, it));
    assert_eq!(state(&a), clean);
}

/// 规则的位置由网卡编号算出，编号相差 60 时也不能重合：先退出的会删掉另一个的规则。
#[test]
fn rule_positions_never_collide() {
    let Some([a]) = hosts::<1>() else { return };
    uplink(&a);
    let conf = |i: u8| NetConf {
        addrs: vec![p(&format!("100.64.0.{i}"))],
        exit: Some(Exit { v4: true, v6: true, lan: true, ..Default::default() }),
        mark: MARK,
        ..Default::default()
    };
    let first = host(&a, tun(&a, Mode::Tun, 0), conf(1));
    a.sh("for i in $(seq 59); do echo link add x type bridge; echo link del x; done | ip -batch -");
    let _second = host(&a, tun(&a, Mode::Tun, 0), conf(2));
    let index = |n: &str| a.sh(&format!("ip -o link show {n}")).split(':').next().unwrap().parse::<u32>().unwrap();
    assert_eq!(index("wwg1") - index("wwg0"), 60);
    stop(&a, first);
    assert_eq!([via(&a, "8.8.8.8"), via(&a, "192.168.2.9")], ["wwg1", "phy"]);
}

/// 两个实例同时启动、同时退出。
#[test]
fn instances_race() {
    let Some([a]) = hosts::<1>() else { return };
    uplink(&a);
    a.sh("echo 1 > /proc/sys/net/ipv4/conf/phy/rp_filter; echo nameserver 192.0.2.53 > /etc/resolv.conf");
    let clean = state(&a);
    for _ in 0..12 {
        a.run(|| {
            let start = Arc::new(std::sync::Barrier::new(2));
            let run = |i: u8| {
                let start = start.clone();
                move || {
                    let conf = NetConf {
                        addrs: vec![p(&format!("100.64.0.{i}"))],
                        exit: Some(Exit { v4: true, v6: true, lan: true, ..Default::default() }),
                        dns: vec![format!("100.64.0.5{i}").parse().unwrap()],
                        forward: vec![Forward { to: p("192.168.2.0/24"), masquerade: true }],
                        mark: MARK,
                        ..Default::default()
                    };
                    let t = Tun::open(&Config { name: "wwg%d".into(), mode: Mode::Tun, mtu: 1420, mac: [0; 6] }).unwrap();
                    start.wait();
                    let mut h = Host::new(&t).unwrap();
                    h.apply(&conf).unwrap();
                    start.wait();
                    drop(h);
                }
            };
            // 新线程继承这台主机的命名空间。
            [1, 2].map(|i| std::thread::spawn(run(i))).into_iter().for_each(|t| t.join().unwrap());
        });
        a.sh("while ip link show type tun | grep -q wwg; do sleep 0.01; done");
        assert_eq!(state(&a), clean);
    }
}

/// ip netns exec 不隔离 /run 和 /etc：两边都叫 wwg0，也不能动对方的记录和备份。
#[test]
fn namespaces_share_etc_and_run() {
    let Some([a]) = hosts::<1>() else { return };
    a.sh("echo nameserver 192.0.2.53 > /etc/resolv.conf; ls -i /etc/resolv.conf > /run/before");
    let b = a.sibling();
    b.sh("ip link set lo up; echo 1 > /proc/sys/net/ipv4/ip_forward");
    let clean = [state(&a), state(&b)];
    let conf = |i: u8| NetConf {
        addrs: vec![p(&format!("100.64.0.{i}"))],
        dns: vec![format!("100.64.0.5{i}").parse().unwrap()],
        forward: vec![Forward { to: p("192.168.2.0/24"), masquerade: true }],
        ..Default::default()
    };
    for turn in 0..2 {
        let (ta, ha) = host(&a, tun(&a, Mode::Tun, 0), conf(1));
        let (tb, hb) = host(&b, tun(&b, Mode::Tun, 0), conf(2));
        assert_eq!((ta.name(), tb.name()), ("wwg0", "wwg0"));
        assert_eq!([&a, &b].map(|n| n.sh("cat /proc/sys/net/ipv4/ip_forward")), ["1\n", "1\n"]);
        if turn == 0 {
            stop(&a, (ta, ha));
            assert!(a.sh("cat /etc/resolv.conf").contains("nameserver 100.64.0.52"));
            stop(&b, (tb, hb));
        } else {
            stop(&b, (tb, hb));
            assert!(a.sh("cat /etc/resolv.conf").contains("nameserver 100.64.0.51"));
            stop(&a, (ta, ha));
        }
        assert_eq!([state(&a), state(&b)], clean);
        a.sh("ls -i /etc/resolv.conf | cmp - /run/before");
    }
    // 崩溃之后整个命名空间都没有了：别处的实例启动时，替它还原 resolv.conf，丢掉它的记录。
    crash(&b, host(&b, tun(&b, Mode::Tun, 0), conf(2)));
    let task = format!("/proc/self/task/{}", b.tid);
    drop(b);
    while std::fs::exists(&task).unwrap() {
        std::thread::sleep(Duration::from_millis(1));
    }
    restart(&a, "wwg0");
    assert_eq!(state(&a), clean[0]);
}

/// 服务常以 umask 077 运行，普通用户仍要能读 resolv.conf；不接管全部解析时，用户自己的搜索域和选项继续有效。
#[test]
fn resolv_conf_stays_usable() {
    let Some([a]) = hosts::<1>() else { return };
    let dns = |search: &[&str], exit| NetConf {
        dns: vec!["100.64.0.53".parse().unwrap()],
        search: search.iter().map(|s| s.to_string()).collect(),
        exit,
        mark: MARK,
        ..Default::default()
    };
    // 安全性：没有副作用以外的要求；这个线程有自己的 umask。
    a.run(|| unsafe { libc::umask(0o077) });
    let old = "# 我的\nsearch old.example lan\nnameserver 192.0.2.53\noptions ndots:2\n";
    a.sh(&format!("printf '{old}' > /etc/resolv.conf; chmod 644 /etc/resolv.conf"));
    let (t, h) = host(&a, tun(&a, Mode::Tun, 0), dns(&["corp.example", "lan"], None));
    assert_eq!(a.sh("stat -c %a /etc/resolv.conf"), "644\n");
    let body = "nameserver 100.64.0.53\nsearch corp.example lan old.example\nnameserver 192.0.2.53\noptions ndots:2\n";
    assert_eq!(a.sh("grep -v '^#' /etc/resolv.conf"), body);
    let h = apply(&a, h, &dns(&[], Some(Exit { v4: true, v6: true, lan: true, ..Default::default() })));
    assert_eq!(a.sh("grep -v '^#' /etc/resolv.conf"), "nameserver 100.64.0.53\n");
    a.run(move || drop(h));
    assert_eq!(a.sh("cat /etc/resolv.conf; stat -c %a /etc/resolv.conf"), format!("{old}644\n"));

    // 是符号链接，指向的文件又另外挂载过：只改挂载上去的内容，不动链接，也不动底下的文件。
    a.sh("mkdir -p /run/dns; echo below > /run/dns/conf; echo 'nameserver 192.0.2.9' > /run/top; ln -sf /run/dns/conf /etc/resolv.conf; mount --bind /run/top /run/dns/conf");
    let (t, h) = host(&a, t, dns(&[], None));
    assert_eq!(a.sh("grep -v '^#' /run/top; readlink /etc/resolv.conf"), "nameserver 100.64.0.53\n/run/dns/conf\n");
    a.run(move || drop(h));
    let left = a.sh("cat /etc/resolv.conf; readlink /etc/resolv.conf; ls /etc | grep resolv.conf; umount /run/dns/conf; cat /etc/resolv.conf");
    assert_eq!(left, "nameserver 192.0.2.9\n/run/dns/conf\nresolv.conf\nbelow\n");

    // 原来没有这个文件时，新建的也要能读。
    a.sh("rm /etc/resolv.conf");
    let (t, h) = host(&a, t, dns(&[], None));
    assert_eq!(a.sh("stat -c %a /etc/resolv.conf"), "644\n");
    a.run(move || drop(h));
    assert_eq!(a.sh("ls /etc | grep resolv.conf; true"), "");

    // 搜索域全都不合法时，不能因此把全部解析都接管过来。
    let (t, h) = a.run(move || {
        let mut h = Host::new(&t).unwrap();
        assert!(h.apply(&dns(&["a b"], None)).is_err());
        (t, h)
    });
    assert_eq!(a.sh("ls /etc | grep resolv.conf; true"), "");
    a.run(move || drop(h));

    // 写不进去：报错，不留下备份，也不动原来的内容。
    a.sh(&format!("printf '{old}' > /run/ro; touch /etc/resolv.conf; mount --bind /run/ro /etc/resolv.conf; mount -o remount,ro,bind /etc/resolv.conf"));
    a.run(move || {
        let mut h = Host::new(&t).unwrap();
        assert!(h.apply(&dns(&[], None)).is_err());
    });
    assert_eq!(a.sh("cat /etc/resolv.conf; ls /etc | grep resolv.conf"), format!("{old}resolv.conf\n"));
}

/// 对端关闭之后要报错；当成“还有包”的话，上层会一直读下去。
#[test]
fn closed_fd_is_an_error() {
    let mut fds = [0; 2];
    // 安全性：fds 有两个元素；之后各由一个对象持有。
    unsafe {
        assert_eq!(libc::pipe(fds.as_mut_ptr()), 0);
        libc::close(fds[1]);
    }
    let mut t = Tun::from_fd(fds[0], 1420).unwrap();
    assert!(t.read(|_| Some(((), 1420)), |_, _| {}).is_err());
}
