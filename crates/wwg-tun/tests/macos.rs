//! 在真实的 macOS 上测试，需要 root；没有时跳过并说明原因。会短暂改动本机的路由、DNS 和防火墙，结束时还原。
//!
//!     cargo test -p wwg-tun --test macos --no-run && sudo target/debug/deps/macos-… --nocapture
#![cfg(target_os = "macos")]
use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use wwg_base::Prefix;
use wwg_tun::{Config, Exit, Forward, Host, Mode, NetConf, Tun};

/// 测试中途失败时，留下的断网保护要去掉，不然这台机器就再也上不了网。
struct Alone(#[allow(dead_code)] MutexGuard<'static, ()>);
impl Drop for Alone {
    fn drop(&mut self) {
        if std::thread::panicking() {
            println!("{}", sh("netstat -rn"));
            println!("清理：{:?}", wwg_tun::clean());
        }
    }
}
/// 都要改动全机共用的设置，只能一个一个来。
fn alone() -> Option<Alone> {
    static ONE: Mutex<()> = Mutex::new(());
    // 安全性：没有参数，不会失败。
    if unsafe { libc::geteuid() } != 0 {
        println!("跳过：需要 root");
        return None;
    }
    Some(Alone(ONE.lock().unwrap_or_else(|e| e.into_inner())))
}
fn sh(cmd: &str) -> String {
    let o = Command::new("sh").args(["-c", cmd]).output().unwrap();
    assert!(o.status.success(), "{cmd}\n{}", String::from_utf8_lossy(&o.stderr));
    String::from_utf8_lossy(&o.stdout).into()
}
fn p(s: &str) -> Prefix {
    s.parse().unwrap()
}
/// 系统会把去往这里的包交给哪张网卡；不可达时为 "reject"，没有路由时为 "none"。
fn via(to: &str) -> String {
    let family = if to.contains(':') { "-inet6" } else { "-inet" };
    let o = Command::new("route").args(["-n", "get", family, to]).output().unwrap();
    let s = String::from_utf8_lossy(&o.stdout);
    if s.contains("REJECT") {
        return "reject".into();
    }
    s.lines().find_map(|l| l.trim().strip_prefix("interface: ")).unwrap_or("none").into()
}
fn gateway() -> String {
    let s = sh("route -n get -inet default");
    s.lines().find_map(|l| l.trim().strip_prefix("gateway: ")).unwrap().into()
}
fn open() -> (Tun, Host) {
    let t = Tun::open(&Config { name: "wwg".into(), mode: Mode::Tun, mtu: 1420, mac: [0; 6] }).unwrap();
    let h = Host::new(&t).unwrap();
    (t, h)
}
fn conf() -> NetConf {
    NetConf { addrs: vec![p("100.64.0.2"), p("fd00:64::2")], routes: vec![p("100.64.0.0/16"), p("fd00:64::/64")], ..Default::default() }
}
fn exit() -> Option<Exit> {
    Some(Exit { v4: true, v6: false, lan: true, ..Default::default() })
}
/// 本机留下的痕迹，前后比较用。邻居和按目的地址派生的路由随时在变，不算；空的防火墙锚点没有作用，也不算。
fn traces() -> String {
    let routes = sh("netstat -rn | awk '$3 !~ /[Ww]/ && $3 !~ /L/ {gsub(/r/, \"\", $3); print $1, $2, $3, $4}'");
    let dns = sh("echo 'list State:/Network/Service/wwg.*' | scutil");
    let rest = sh(
        "sysctl net.inet.ip.forwarding net.inet6.ip6.forwarding; for a in $(pfctl -a com.apple -s Anchors 2>/dev/null | grep wwg-); do pfctl -a $a -s rules 2>/dev/null; pfctl -a $a -s nat 2>/dev/null; done; ls /var/run | grep wwg- || true",
    );
    [routes, dns, rest].concat()
}

fn sum(parts: &[&[u8]]) -> u16 {
    let mut s = 0u32;
    for b in parts.iter().flat_map(|p| p.chunks(2)) {
        s += u32::from(b[0]) << 8 | u32::from(*b.get(1).unwrap_or(&0));
    }
    while s >> 16 != 0 {
        s = (s & 0xffff) + (s >> 16);
    }
    !s as u16
}
fn ip4(proto: u8, src: Ipv4Addr, dst: Ipv4Addr, body: &[u8]) -> Vec<u8> {
    let mut h = vec![0x45, 0, 0, 0, 0, 1, 0, 0, 64, proto, 0, 0];
    h[2..4].copy_from_slice(&(20 + body.len() as u16).to_be_bytes());
    h.extend([src.octets(), dst.octets()].concat());
    let c = sum(&[&h]);
    h[10..12].copy_from_slice(&c.to_be_bytes());
    h.extend(body);
    h
}
fn udp(src: (Ipv4Addr, u16), dst: (Ipv4Addr, u16), data: &[u8]) -> Vec<u8> {
    let len = (8 + data.len() as u16).to_be_bytes();
    ip4(17, src.0, dst.0, &[&src.1.to_be_bytes()[..], &dst.1.to_be_bytes(), &len, &[0, 0], data].concat())
}
fn syn(src: (Ipv4Addr, u16), dst: (Ipv4Addr, u16)) -> Vec<u8> {
    let mut t = [&src.1.to_be_bytes()[..], &dst.1.to_be_bytes(), &[0, 0, 0, 1, 0, 0, 0, 0, 0x50, 2, 0xff, 0xff, 0, 0, 0, 0]].concat();
    let c = sum(&[&src.0.octets(), &dst.0.octets(), &[0, 6, 0, 20], &t]);
    t[16..18].copy_from_slice(&c.to_be_bytes());
    ip4(6, src.0, dst.0, &t)
}
/// 从隧道里取包，直到有一个符合要求。
fn take(t: &mut Tun, mut want: impl FnMut(&[u8]) -> bool) -> Option<Vec<u8>> {
    let end = Instant::now() + Duration::from_secs(5);
    let mut got = None;
    while got.is_none() && Instant::now() < end {
        let more = t.read(
            |b| {
                if got.is_none() && want(b) {
                    got = Some(b.to_vec());
                }
                None::<((), usize)>
            },
            |_, _| {},
        );
        if !more.unwrap() {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    got
}
const ME: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 2);
const PEER: Ipv4Addr = Ipv4Addr::new(100, 64, 9, 9);
fn to(b: &[u8]) -> Ipv4Addr {
    if b[0] >> 4 == 4 { Ipv4Addr::from(<[u8; 4]>::try_from(&b[16..20]).unwrap()) } else { Ipv4Addr::UNSPECIFIED }
}

#[test]
fn packets_move() {
    let Some(_one) = alone() else { return };
    let (mut t, mut h) = open();
    h.apply(&conf()).unwrap();
    let app = UdpSocket::bind("0.0.0.0:0").unwrap();
    app.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    // 一口气发出的包都要到，哪怕还没有人来取。
    for i in 0..300u16 {
        app.send_to(&i.to_be_bytes(), (PEER, 7)).unwrap();
    }
    let mut n = 0u16;
    let last = take(&mut t, |b| {
        if to(b) == PEER {
            assert_eq!(b[28..30], n.to_be_bytes());
            n += 1;
        }
        n == 300
    });
    let last = last.unwrap_or_else(|| panic!("只收到 {n} 个"));
    assert_eq!(last[12..16], ME.octets());
    let port = u16::from_be_bytes([last[20], last[21]]);
    t.write(&udp((PEER, 7), (ME, port), b"hi"));
    t.flush();
    let mut b = [0; 9];
    assert_eq!(app.recv_from(&mut b).unwrap(), (2, (PEER, 7).into()));
    // 发给自己的
    for own in ["100.64.0.2", "fd00:64::2"] {
        let a = UdpSocket::bind((own.parse::<IpAddr>().unwrap(), 0)).unwrap();
        a.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        // 不绑定地址的也一样，来源就是这个地址
        let any = UdpSocket::bind(if own.contains(':') { "[::]:0" } else { "0.0.0.0:0" }).unwrap();
        for from in [&a, &any] {
            from.send_to(b"me", a.local_addr().unwrap()).unwrap();
            if own.contains(':') {
                // IPv6 的照样进隧道，程序把它写回去
                let mut back = take(&mut t, |b| b[0] >> 4 == 6 && b[6] == 17).unwrap();
                assert_eq!(back[8..24], back[24..40]);
                // 系统以为不出本机，没有算校验和
                (back[46], back[47]) = (0, 0);
                let c = sum(&[&back[8..40], &[0, 0, 0, 17], &back[4..6], &back[40..]]);
                back[46..48].copy_from_slice(&c.to_be_bytes());
                t.write(&back);
                t.flush();
            }
            let got = a.recv_from(&mut b).unwrap_or_else(|e| panic!("{own} 连不上自己：{e}\n{}", sh("netstat -s -p ip6; netstat -s -p udp; ifconfig")));
            assert_eq!((got.0, got.1.ip().to_string()), (2, own.to_string()));
        }
    }
}

/// 包经网卡来回一趟，以及短暂休息的准头。只打印出来看：慢了会拖累吞吐，又看不出是谁慢。
#[test]
fn round_trips_are_quick() {
    let Some(_one) = alone() else { return };
    let (mut t, mut h) = open();
    h.apply(&conf()).unwrap();
    let half = |mut v: Vec<f64>| {
        v.sort_by(f64::total_cmp);
        format!("中位 {:.2}，P90 {:.2} 毫秒", v[v.len() / 2], v[v.len() * 9 / 10])
    };
    let ms = |t: Instant| t.elapsed().as_secs_f64() * 1e3;
    let nap = |_| {
        let t = Instant::now();
        std::thread::sleep(Duration::from_micros(500));
        ms(t)
    };
    // 安全性：参数都是调用期间有效的指针和它的长度；描述符只在这里用。
    let event = |_| unsafe {
        let t = Instant::now();
        let kq = libc::kqueue();
        let c = libc::kevent {
            ident: 1,
            filter: libc::EVFILT_TIMER,
            flags: libc::EV_ADD | libc::EV_ONESHOT,
            fflags: libc::NOTE_NSECONDS | libc::NOTE_CRITICAL,
            data: 500_000,
            udata: std::ptr::null_mut(),
        };
        let mut got = c;
        libc::kevent(kq, &c, 1, &mut got, 1, std::ptr::null());
        libc::close(kq);
        ms(t)
    };
    let measure = |what: &str| {
        let far = (0..100).map(|_| {
            let t = Instant::now();
            std::thread::sleep(Duration::from_millis(5));
            ms(t)
        });
        let far = half(far.collect());
        println!("{what}：休息 0.5 毫秒 {}；严格的定时事件 {}；休息 5 毫秒 {far}", half((0..200).map(nap).collect()), half((0..200).map(event).collect()));
    };
    println!();
    measure("什么都不设");
    std::thread::scope(|s| {
        s.spawn(|| {
            // 安全性：只传标量。
            let r = unsafe { libc::pthread_set_qos_class_self_np(libc::qos_class_t::QOS_CLASS_USER_INTERACTIVE, 0) };
            measure(&format!("线程设为交互 {r}"));
        });
    });
    #[allow(deprecated)] // 不值得为一个函数再加依赖
    std::thread::scope(|s| {
        s.spawn(|| {
            let mut tier = (0xff << 16) | 1; // LATENCY_QOS_TIER_0
            // 安全性：tier 是一个整数，长度与之一致。
            let r = unsafe { libc::thread_policy_set(libc::mach_thread_self(), libc::THREAD_LATENCY_QOS_POLICY as _, &mut tier, 1) };
            measure(&format!("线程不许推迟 {r}"));
        });
    });
    unsafe extern "C" {
        fn task_policy_set(task: libc::mach_port_t, flavor: u32, info: *const i32, count: u32) -> i32;
    }
    let tiers = [(0xff << 16) | 1, (0xfe << 16) | 1]; // TASK_BASE_QOS_POLICY：延迟、吞吐都是第 0 级
    // 安全性：两个整数，长度与之一致。
    #[allow(deprecated)]
    let r = unsafe { task_policy_set(libc::mach_task_self(), 8, tiers.as_ptr(), 2) };
    measure(&format!("进程不许推迟 {r}"));
    let app = UdpSocket::bind("0.0.0.0:0").unwrap();
    app.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let port = app.local_addr().unwrap().port();
    let echo = std::thread::spawn(move || {
        for _ in 0..200 {
            let mut p = libc::pollfd { fd: t.watch(), events: libc::POLLIN, revents: 0 };
            // 安全性：只有一项，调用期间有效。
            unsafe { libc::poll(&mut p, 1, 2000) };
            take(&mut t, |b| to(b) == PEER);
            t.write(&udp((PEER, 7), (ME, port), b"hi"));
            t.flush();
        }
    });
    let trip = |_| {
        let (t, mut b) = (Instant::now(), [0; 9]);
        app.send_to(b"hi", (PEER, 7)).unwrap();
        app.recv_from(&mut b).unwrap();
        let took = ms(t);
        std::thread::sleep(Duration::from_millis(3));
        took
    };
    println!("经网卡来回：{}", half((0..200).map(trip).collect()));
    echo.join().unwrap();
}

#[test]
fn routes_follow_config() {
    let Some(_one) = alone() else { return };
    let before = traces();
    let (up, gw) = (via("192.0.2.1"), gateway());
    println!("上网的网卡 {up}，网关 {gw}");
    // 恶意的 DHCP 推送的路由
    sh(&format!("route -n add -net 8.0.0.0/8 {gw}; route -n add -host 9.9.9.9 {gw}"));
    {
        let (mut t, mut h) = open();
        let tun = &t.name().to_string();
        h.apply(&conf()).unwrap();
        assert_eq!([via("100.64.9.9"), via("fd00:64::9"), via("1.1.1.1"), via("9.9.9.9")], [tun, tun, &up, &up].map(String::clone));

        let c = NetConf { exit: exit(), direct: vec![p("198.51.100.0/24")], ..conf() };
        h.apply(&c).unwrap();
        for to in ["1.1.1.1", "200.1.1.1", "8.8.8.8", "9.9.9.9", "100.64.9.9"] {
            assert_eq!(via(to), *tun, "{to}\n{}", sh("netstat -rn"));
        }
        assert_eq!([via(&gw), via("198.51.100.1"), via("2606:4700::1")], [&up[..], &up, "reject"]);
        // 应用的连接进隧道
        let far = SocketAddr::from(([1, 1, 1, 1], 443));
        let _ = TcpStream::connect_timeout(&far, Duration::from_millis(300));
        let first = take(&mut t, |b| to(b) == Ipv4Addr::new(1, 1, 1, 1)).unwrap();
        assert_eq!(first[12..16], ME.octets());
        // 指明了物理网卡的不进
        assert!(bound(&up, far), "绑定 {up} 之后连不出去\n{}", sh("netstat -rn"));
        // 再来一次什么也不变
        let now = sh("netstat -rn");
        h.refresh().unwrap();
        assert_eq!(sh("netstat -rn | wc -l"), format!("{:>8}\n", now.lines().count()));

        h.apply(&NetConf { exit: exit(), fallback: true, ..conf() }).unwrap();
        assert_eq!([via("1.1.1.1"), via("2606:4700::1")], [tun.clone(), via("2606:4700::1")]);
        assert_ne!(via("2606:4700::1"), "reject");
        h.apply(&NetConf { exits: vec![p("203.0.113.0/24")], ..conf() }).unwrap();
        assert_eq!([via("203.0.113.9"), via("1.1.1.1"), via("9.9.9.9")], [tun, &up, &up].map(String::clone));
        // 借来的地址：绑定它的连接都进隧道
        let ip: IpAddr = "203.0.113.77".parse().unwrap();
        h.apply(&NetConf { borrow: vec![ip], ..conf() }).unwrap();
        let s = UdpSocket::bind((ip, 0)).unwrap();
        s.send_to(b"x", "1.1.1.1:9").unwrap();
        let first = take(&mut t, |b| to(b) == Ipv4Addr::new(1, 1, 1, 1)).unwrap_or_else(|| panic!("{}", sh("netstat -rn")));
        assert_eq!(first[12..16], [203, 0, 113, 77]);
        assert_eq!(via("1.1.1.1"), up);
    }
    sh("route -n delete -net 8.0.0.0/8; route -n delete -host 9.9.9.9");
    assert_eq!(traces(), before);
}
/// 绑定网卡之后能不能连上。
fn bound(nic: &str, to: SocketAddr) -> bool {
    let nic = std::ffi::CString::new(nic).unwrap();
    // 安全性：参数都是指向有效内存的指针和它的长度；fd 只在这里用。
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
        let i = libc::if_nametoindex(nic.as_ptr());
        assert_eq!(libc::setsockopt(fd, libc::IPPROTO_IP, libc::IP_BOUND_IF, (&raw const i).cast(), 4), 0);
        let SocketAddr::V4(a) = to else { panic!() };
        let mut s: libc::sockaddr_in = std::mem::zeroed();
        (s.sin_len, s.sin_family, s.sin_port) = (16, libc::AF_INET as u8, a.port().to_be());
        s.sin_addr.s_addr = u32::from_ne_bytes(a.ip().octets());
        let ok = libc::connect(fd, (&raw const s).cast(), 16) == 0;
        if !ok {
            println!("{}", std::io::Error::last_os_error());
        }
        libc::close(fd);
        ok
    }
}

/// 进程被强行终止后，流量不会从原来的网络漏出去；下一个进程接手，或者清理干净。
#[test]
fn crash_stays_closed() {
    if std::env::var_os("WWG_CHILD").is_some() {
        let (t, mut h) = open();
        let forward = vec![Forward { to: p("0.0.0.0/0"), masquerade: true }];
        h.apply(&NetConf { exit: exit(), forward, dns: vec![PEER.into()], ..conf() }).unwrap();
        println!("\nready {}", t.name());
        std::thread::sleep(Duration::from_secs(60));
        return;
    }
    let Some(_one) = alone() else { return };
    let before = traces();
    let start = || {
        let me = std::env::current_exe().unwrap();
        let args = ["crash_stays_closed", "--exact", "--nocapture"];
        let mut c = Command::new(me).args(args).env("WWG_CHILD", "1").stdout(Stdio::piped()).spawn().unwrap();
        let mut lines = BufReader::new(c.stdout.take().unwrap()).lines().map_while(Result::ok);
        let name = lines.find_map(|l| l.strip_prefix("ready ").map(str::to_string)).unwrap();
        assert_eq!(via("1.1.1.1"), name);
        c.kill().unwrap();
        c.wait().unwrap();
        while via("1.1.1.1") == name {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!([via("1.1.1.1"), via("200.0.0.1"), via("100.64.9.9")], ["reject"; 3], "{}", sh("netstat -rn"));
        assert!(TcpStream::connect_timeout(&([1, 1, 1, 1], 443).into(), Duration::from_secs(2)).is_err());
        name
    };
    start();
    let (t, mut h) = open();
    assert_eq!(via("1.1.1.1"), "reject"); // 还没有设置之前也不漏
    h.apply(&NetConf { exit: exit(), ..conf() }).unwrap();
    assert_eq!(via("1.1.1.1"), t.name());
    drop((h, t));
    assert_eq!(traces(), before);
    start();
    wwg_tun::clean().unwrap();
    assert_eq!(traces(), before);
}

/// 名字解析交给隧道里的服务器。
#[test]
fn names_go_through_the_tunnel() {
    let Some(_one) = alone() else { return };
    let (mut t, mut h) = open();
    let stop = Arc::new(AtomicBool::new(false));
    let base = NetConf { dns: vec![PEER.into()], ..conf() };
    h.apply(&base).unwrap();
    let done = stop.clone();
    // 不论问什么都回答 203.0.113.5
    let server = std::thread::spawn(move || {
        while !done.load(Relaxed) {
            let Some(q) = take(&mut t, |b| to(b) == PEER && b[9] == 17 || done.load(Relaxed)) else { continue };
            if to(&q) != PEER {
                continue;
            }
            let (port, q) = (u16::from_be_bytes([q[20], q[21]]), &q[28..]);
            let end = 12 + q[12..].iter().position(|&b| b == 0).unwrap() + 5;
            let a = q[end - 3] == 1;
            let mut r = [&q[..2], &[0x81, 0x80, 0, 1, 0, a as u8, 0, 0, 0, 0], &q[12..end]].concat();
            if a {
                r.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 203, 0, 113, 5]);
            }
            t.write(&udp((PEER, 53), (ME, port), &r));
            t.flush();
        }
    });
    let ask = |name: &str| {
        sh("dscacheutil -flushcache; killall -HUP mDNSResponder; sleep 1");
        sh(&format!("dscacheutil -q host -a name {name}")).contains("203.0.113.5")
    };
    let all = ask("one.example.com");
    let show = sh("scutil --dns");
    h.apply(&NetConf { split: vec!["corp.example".into()], search: vec!["wwg.internal".into()], ..base }).unwrap();
    let split = [ask("a.corp.example"), ask("printer.wwg.internal"), ask("printer"), ask("github.com")];
    let show = format!("{show}\n————\n{}", sh("scutil --dns"));
    drop(h);
    let after = ask("a.corp.example");
    stop.store(true, Relaxed);
    server.join().unwrap();
    assert_eq!((all, split, after), (true, [true, true, true, false], false), "{show}");
}

#[test]
fn hears_changes() {
    let Some(_one) = alone() else { return };
    let (tx, rx) = channel();
    wwg_tun::on_change(move || _ = tx.send(())).unwrap();
    let quiet = rx.recv_timeout(Duration::from_secs(3)).is_err();
    println!("三秒内没有动静：{quiet}");
    while rx.try_recv().is_ok() {}
    sh("ifconfig lo0 alias 192.0.2.77/32");
    let heard = rx.recv_timeout(Duration::from_secs(5));
    sh("ifconfig lo0 -alias 192.0.2.77");
    heard.unwrap();
}

/// 替别的成员转发：到公网要伪装，没有列出的内网去不了。
#[test]
fn forwards_for_others() {
    let Some(_one) = alone() else { return };
    let before = traces();
    let (mut t, mut h) = open();
    let gw: Ipv4Addr = gateway().parse().unwrap();
    h.apply(&NetConf { forward: vec![Forward { to: p("0.0.0.0/0"), masquerade: true }], ..conf() }).unwrap();
    let show = sh(&format!("pfctl -s info 2>&1; pfctl -a com.apple/wwg-{0} -s nat 2>&1; pfctl -a com.apple/wwg-{0} -s rules -vv 2>&1", t.name()));
    println!("{show}");
    let far = Ipv4Addr::new(1, 1, 1, 1);
    let mut reach = |dst: Ipv4Addr, port: u16| {
        t.write(&syn((PEER, 40000 + port), (dst, port)));
        t.flush();
        take(&mut t, |b| to(b) == PEER && b[12..16] == dst.octets()).is_some()
    };
    let got = [reach(far, 443), reach(gw, 53), reach(gw, 80)];
    let state = sh("pfctl -s state 2>/dev/null | grep 100.64 || true; pfctl -s nat 2>&1; pfctl -s rules 2>&1");
    drop(h);
    drop(t);
    assert_eq!(got, [true, false, false], "{state}");
    assert_eq!(traces(), before);
    std::io::stdout().flush().unwrap();
}
