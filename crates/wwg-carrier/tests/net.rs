//! 回环上的真实收发。
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;
use wwg_base::{Buf, Rng, now};
use wwg_carrier::{Kind, Net, NetEvent, NetOpts, SockId};

const KEY: [u8; 32] = [3; 32];
const V4: &str = "127.0.0.1:0";
const V6: &str = "[::1]:0";

fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}
/// 回环地址；系统关闭了 IPv6 时只有 IPv4。
fn loopbacks() -> Vec<&'static str> {
    let six = std::net::UdpSocket::bind(V6).is_ok();
    if !six {
        eprintln!("本机没有 IPv6，跳过这部分");
    }
    [V4, V6][..1 + six as usize].to_vec()
}
fn net() -> Net {
    Net::new(NetOpts::default()).unwrap()
}
/// 第 i 个数据报：长度和内容都由种子决定，收到后可以核对。
fn packet(seed: u64, i: u64) -> Vec<u8> {
    let mut r = Rng(seed << 32 | i);
    let n = 24 + r.below(1500 - 24) as usize;
    let mut v = i.to_be_bytes().to_vec();
    v.resize(n, 0);
    v[8..].iter_mut().for_each(|b| *b = r.next() as u8);
    v
}
fn put(n: &mut Net, sock: SockId, to: SocketAddr, lane: usize, data: &[u8]) -> bool {
    n.tx.slot(sock, to, lane, data.len()).map(|b| b.copy_from_slice(data)).is_some()
}
/// 收一轮，把（套接字，来源，内容）交给 f。
fn pull(n: &mut Net, timeout: f64, mut f: impl FnMut(SockId, SocketAddr, &[u8])) {
    n.wait(timeout);
    take(n, &mut f);
}
fn take(n: &mut Net, f: &mut impl FnMut(SockId, SocketAddr, &[u8])) {
    while let Some(b) = n.recv() {
        for p in b.pkts {
            f(b.sock, p.from, p.buf.datagram(p.len as usize));
        }
    }
}
fn until(limit: f64, mut done: impl FnMut() -> bool) {
    let t = now();
    while !done() {
        assert!(now() - t < limit, "等待超时");
    }
}

#[test]
fn udp_in_order() {
    for ip in loopbacks() {
        let (mut a, mut b) = (net(), net());
        let (sa, sb) = (a.open_udp(addr(ip)).unwrap(), b.open_udp(addr(ip)).unwrap());
        let (from, to) = (a.local(sa).unwrap(), b.local(sb).unwrap());
        assert!(from.port() >= 1024 && from != to);
        assert!(!put(&mut a, sa, addr(if ip == V4 { V6 } else { V4 }), 0, &[1; 30]), "地址族不符");
        // 长度成串：连续相同的、末尾短一截的、突然变长的。
        let mut r = Rng(5);
        let (mut sent, mut got, mut len) = (vec![], vec![], 1000);
        for i in 0..3000u64 {
            if r.below(20) == 0 {
                len = 1 + r.below(Buf::RX_LEN as u64) as usize;
            }
            let n = if r.below(40) == 0 { 1 + r.below(len as u64) as usize } else { len };
            let mut p = packet(1, i);
            p.resize(n, i as u8);
            assert!(put(&mut a, sa, to, 0, &p));
            sent.push(p);
            if i % 100 == 99 {
                a.tx.flush();
                until(2.0, || {
                    pull(&mut b, 0.01, |s, f, d| {
                        assert!(s == sb && f == from);
                        got.push(d.to_vec());
                    });
                    assert!(b.drained());
                    got.len() == sent.len()
                });
            }
        }
        assert!(sent == got);
        let st = a.tx.stats;
        assert!(st.calls < 800, "没有合并：{st:?}");
        assert_eq!((st.full, st.too_big, st.unreachable, st.other), (0, 0, 0, 0));
        a.close(sa);
        assert!(a.local(sa).is_none() && !put(&mut a, sa, to, 0, &[0; 30]) && !a.tx.room(sa));
    }
}

/// 两类包交错写入，各自成批，互不打断。目的地址变化时先发出旧的一批。
#[test]
fn lanes() {
    let (mut a, mut b) = (net(), net());
    let sa = a.open_udp(addr(V4)).unwrap();
    let socks = [b.open_udp(addr(V4)).unwrap(), b.open_udp(addr(V4)).unwrap()];
    let to = socks.map(|s| b.local(s).unwrap());
    for i in 0..50u8 {
        assert!(put(&mut a, sa, to[0], 0, &[i; 1200]));
        assert!(put(&mut a, sa, to[0], 1, &[100 + i; 700]));
    }
    assert_eq!(a.tx.stats.calls, 0);
    // 不存在的套接字、道和长度都只得到 None，不影响正在攒的。
    assert!(a.tx.slot(0, addr("0.0.0.0:0"), 0, 50).is_none() && a.tx.slot(sa + 1, to[0], 0, 50).is_none());
    assert!(a.tx.slot(sa, to[0], 2, 50).is_none() && a.tx.slot(sa, to[0], 0, 0).is_none() && a.tx.slot(sa, to[0], 0, 1543).is_none());
    assert!(put(&mut a, sa, to[1], 0, &[99; 1200]));
    assert_eq!(a.tx.stats.calls, 1, "只有第 0 道换了地址");
    a.tx.flush();
    assert_eq!(a.tx.stats.calls, 3);
    let mut got: HashMap<_, Vec<u8>> = HashMap::new();
    until(2.0, || {
        pull(&mut b, 0.01, |s, _, d| {
            assert!(d.iter().all(|x| *x == d[0]));
            got.entry((s, d.len())).or_default().push(d[0]);
        });
        got.values().map(Vec::len).sum::<usize>() == 101
    });
    assert_eq!(got[&(socks[0], 1200)], (0..50).collect::<Vec<u8>>());
    assert_eq!(got[&(socks[0], 700)], (100..150).collect::<Vec<u8>>());
    assert_eq!(got[&(socks[1], 1200)], [99]);
    // 一批最多 60 个：旧内核超过 64 段就拒绝。
    let (calls, mut n) = (a.tx.stats.calls, 0);
    (0..130).for_each(|_| assert!(put(&mut a, sa, to[0], 0, &[1; 100])));
    a.tx.flush();
    assert_eq!(a.tx.stats.calls, calls + 3);
    until(2.0, || {
        pull(&mut b, 0.01, |_, _, _| n += 1);
        n == 130
    });
    // 关闭套接字时，为它攒着的包先发出。
    assert!(put(&mut a, sa, to[1], 1, &[5; 40]));
    a.close(sa);
    pull(&mut b, 1.0, |s, _, d| assert!(s == socks[1] && d == [5; 40]));
}

#[test]
fn hundreds_of_sockets() {
    let (mut a, mut b) = (net(), net());
    let sb = b.open_udp(addr(V4)).unwrap();
    let to = b.local(sb).unwrap();
    let socks: Vec<SockId> = (0..400).map(|_| a.open_udp(addr(V4)).unwrap()).collect();
    let by_addr: HashMap<SocketAddr, SockId> = socks.iter().map(|&s| (a.local(s).unwrap(), s)).collect();
    assert_eq!(by_addr.len(), 400);
    for round in 0..3u8 {
        for s in &socks {
            for i in 0..5 {
                assert!(put(&mut a, *s, to, 0, &[&s.to_be_bytes()[..], &[round, i], &[7; 100]].concat()));
            }
        }
        a.tx.flush();
        let mut back = vec![];
        until(3.0, || {
            pull(&mut b, 0.01, |_, from, d| {
                assert_eq!(d[..4], by_addr[&from].to_be_bytes());
                back.push((from, d.to_vec()));
            });
            back.len() == 2000
        });
        for (from, d) in back {
            assert!(put(&mut b, sb, from, 1, &d));
        }
        b.tx.flush();
        let mut seen: HashMap<SockId, u8> = HashMap::new();
        until(3.0, || {
            pull(&mut a, 0.01, |s, from, d| {
                assert!(from == to && d[..4] == s.to_be_bytes() && d[4] == round);
                let n = seen.entry(s).or_default();
                assert_eq!(d[5], *n, "同一套接字上的顺序");
                *n += 1;
            });
            seen.values().map(|n| *n as usize).sum::<usize>() == 2000
        });
    }
    // 关闭后编号不再有效，新开的不会与旧的重号。
    for s in &socks {
        a.close(*s);
    }
    let again: Vec<SockId> = (0..400).map(|_| a.open_udp(addr(V4)).unwrap()).collect();
    assert!(again.iter().all(|s| !socks.contains(s)));
}

/// 在一轮处理的中途随意关闭、重开：描述符、端口和表里的位置都会立刻被再用，内容和事件不能串到新的上面。
#[test]
fn reopened_in_the_middle() {
    let (mut a, mut b, mut r) = (net(), net(), Rng(31));
    let sa = a.open_udp(addr(V4)).unwrap();
    // 每个端口上现在是第几代、编号是多少。
    let mut ports: Vec<(SocketAddr, u32, SockId)> = (0..12)
        .map(|_| {
            let s = b.open_udp(addr(V4)).unwrap();
            (b.local(s).unwrap(), 1, s)
        })
        .collect();
    let (l, mut got) = (b.listen(Kind::Tcp, addr(V4)).unwrap(), 0);
    b.set_stream_keys(vec![KEY]);
    let to = b.local(l).unwrap();
    let mut dials: Vec<(SockId, bool, u32)> = vec![]; // 发起方：编号、连上了没有、已发个数
    let mut serial: HashMap<SockId, u32> = HashMap::new(); // 发起方的编号 → 第几条
    let mut peers: HashMap<SockId, (u32, u32)> = HashMap::new(); // 接受方的编号 → 第几条、下一个
    let mut gone = std::collections::HashSet::new();
    let (mut count, mut frames, mut reopened) = (0, 0, 0);
    let last = std::net::UdpSocket::bind(V4).unwrap();
    last.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    for _ in 0..1500 {
        for _ in 0..20 {
            let i = r.below(12) as usize;
            let tag = [&(i as u32).to_be_bytes()[..], &ports[i].1.to_be_bytes(), &[7; 60]].concat();
            assert!(put(&mut a, sa, ports[i].0, r.below(2) as usize, &tag));
        }
        if dials.len() < 6 {
            let s = a.connect(Kind::Tcp, to, &KEY, "").unwrap();
            count += 1;
            serial.insert(s, count);
            dials.push((s, false, 0));
        }
        for (s, open, n) in &mut dials {
            for _ in 0..r.below(5) * *open as u64 {
                assert!(put(&mut a, *s, to, 0, &[&serial[s].to_be_bytes()[..], &n.to_be_bytes(), &[9; 90]].concat()));
                *n += 1;
            }
        }
        a.tx.flush();
        // 有的系统上回环不是立刻送到的：最后发的到了，前面的也都到了，不会落到之后重开的套接字上。
        assert!(put(&mut a, sa, last.local_addr().unwrap(), 0, &[0; 60]));
        a.tx.flush();
        last.recv(&mut [0; 60]).unwrap();
        if r.below(4) == 0 {
            let (s, ..) = dials.swap_remove(r.below(dials.len() as u64) as usize);
            a.close(s);
            assert!(!put(&mut a, s, to, 0, &[0; 30]));
        }
        a.wait(0.0);
        assert!(a.recv().is_none());
        while let Some(e) = a.event() {
            let (NetEvent::Connected(s) | NetEvent::Closed(s)) = e else { panic!("{e:?}") };
            let i = dials.iter().position(|d| d.0 == s).expect("已经关闭的");
            dials[i].1 = true;
            if e == NetEvent::Closed(s) {
                dials.swap_remove(i); // 被对方关闭
            }
        }
        b.wait(0.0);
        while let Some(e) = b.event() {
            match e {
                NetEvent::Accepted { sock, .. } => assert!(peers.insert(sock, (0, 0)).is_none()),
                NetEvent::Closed(s) => assert!(peers.remove(&s).is_some() && gone.insert(s)),
                _ => panic!("{e:?}"),
            }
        }
        while let Some(x) = b.recv() {
            let s = x.sock;
            for p in x.pkts {
                let d = p.buf.datagram(p.len as usize);
                let word = |i: usize| u32::from_be_bytes(d[i..i + 4].try_into().unwrap());
                if d.len() == 68 {
                    let (_, turn, now) = ports[word(0) as usize];
                    assert_eq!((turn, now), (word(4), s), "发给旧套接字的");
                    got += 1;
                } else {
                    let (who, next) = peers.get_mut(&s).expect("没有这条流，或已经关闭");
                    if *next == 0 {
                        *who = word(0);
                    }
                    assert_eq!((*who, *next), (word(0), word(4)));
                    *next += 1;
                    frames += 1;
                }
            }
            if r.below(6) == 0 {
                // 端口不变，编号必须是新的；还没收的随旧套接字丢掉。
                let (at, turn, old) = &mut ports[r.below(12) as usize];
                b.close(*old);
                let s = b.open_udp(*at).unwrap();
                assert!(s != *old && gone.insert(*old));
                (*turn, *old) = (*turn + 1, s);
                reopened += 1;
            }
            if r.below(20) == 0
                && let Some(&s) = peers.keys().next()
            {
                b.confirm(s);
                b.close(s);
                peers.remove(&s);
                gone.insert(s);
            }
        }
        assert!(ports.iter().all(|p| !gone.contains(&p.2)));
    }
    assert!(got > 5000 && frames > 1000 && reopened > 500 && count > 100, "{got} {frames} {reopened} {count}");
}

/// 取走、调换缓冲之后，已取走的内容不变，新到的也不串。
#[test]
fn taken_buffers() {
    let (mut a, mut b) = (net(), net());
    let (sa, sb) = (a.open_udp(addr(V4)).unwrap(), b.open_udp(addr(V4)).unwrap());
    let to = b.local(sb).unwrap();
    let mut r = Rng(9);
    let (mut kept, mut n) = (vec![], 0);
    for i in 0..5000u64 {
        assert!(put(&mut a, sa, to, 0, &packet(2, i)));
        if r.below(30) > 0 && i < 4999 {
            continue;
        }
        a.tx.flush();
        until(2.0, || {
            b.wait(0.01);
            while let Some(batch) = b.recv() {
                let len = batch.pkts.len();
                for p in batch.pkts.iter_mut() {
                    assert!(p.buf.datagram(p.len as usize) == packet(2, n), "第 {n} 个");
                    n += 1;
                }
                for p in batch.pkts.iter_mut().filter(|_| r.below(3) == 0) {
                    kept.push((p.len, std::mem::take(&mut p.buf)));
                }
                let (x, y) = (r.below(len as u64) as usize, r.below(len as u64) as usize);
                batch.pkts.swap(x, y);
            }
            n == i + 1
        });
    }
    assert!(kept.len() > 1000);
    for (len, mut b) in kept {
        let d = b.datagram(len as usize);
        assert!(d == packet(2, u64::from_be_bytes(d[..8].try_into().unwrap())));
    }
}

/// 同一套接字一轮最多取四批，其余留到下一轮；没取完时 drained 为 false。
#[test]
fn four_batches() {
    let (mut a, mut b) = (net(), net());
    let (sa, sb) = (a.open_udp(addr(V4)).unwrap(), b.open_udp(addr(V4)).unwrap());
    let to = b.local(sb).unwrap();
    (0..300).for_each(|i| assert!(put(&mut a, sa, to, 0, &packet(3, i))));
    a.tx.flush();
    std::thread::sleep(Duration::from_millis(50)); // macOS 上发完不等于都到了
    for want in [vec![64; 4], vec![44]] {
        b.wait(1.0);
        assert!(!b.drained());
        let mut got = vec![];
        while let Some(x) = b.recv() {
            got.push(x.pkts.len());
        }
        assert_eq!(b.drained(), want.len() == 1);
        assert_eq!(got, want);
    }
    b.wait(0.0);
    assert!(b.recv().is_none() && b.drained());
}

#[test]
fn timing_and_waker() {
    fn shared<T: Clone + Send + Sync + 'static>(_: &T) {}
    shared(&net().waker());
    let mut n = net();
    let mut best = f64::MAX;
    for _ in 0..100 {
        let t = now();
        n.wait(0.0005);
        let d = now() - t;
        assert!(d > 0.00049, "提早返回 {d}");
        best = best.min(d);
    }
    // macOS 会把相近的唤醒合在一起，稍晚一点。
    let late = if cfg!(target_os = "macos") { 0.001 } else { 0.0006 };
    assert!(best < late, "精度不够：{best}");
    for t in [0.0, -1.0, f64::NAN] {
        n.wait(t);
    }
    let w = n.waker();
    let t = now();
    let h = std::thread::spawn({
        let w = w.clone();
        move || {
            std::thread::sleep(Duration::from_millis(50));
            w.wake();
        }
    });
    n.wait(f64::INFINITY);
    assert!((0.049..1.0).contains(&(now() - t)));
    h.join().unwrap();
    // 先唤醒后等待也不会丢；用掉之后不再重复。
    w.wake();
    w.wake();
    let t = now();
    n.wait(5.0);
    assert!(now() - t < 1.0);
    let t = now();
    n.wait(0.02);
    assert!(now() - t > 0.019);
}

#[cfg(unix)]
#[test]
fn watch_other_fd() {
    use std::os::fd::AsRawFd;
    let (mut x, y) = std::os::unix::net::UnixStream::pair().unwrap();
    let mut n = net();
    n.watch(y.as_raw_fd()).unwrap();
    let t = now();
    n.wait(0.02);
    assert!(now() - t > 0.019);
    x.write_all(b"!").unwrap();
    for _ in 0..3 {
        let t = now();
        n.wait(5.0); // 没读空就一直返回
        assert!(now() - t < 1.0 && n.recv().is_none() && n.drained());
    }
}

/// 一对已接通的流：发起方、接受方。
struct Pair {
    a: Net,
    b: Net,
    sa: SockId,
    sb: SockId,
}
fn dial(a: &mut Net, kind: Kind, to: SocketAddr, key: &[u8; 32]) -> SockId {
    let s = a.connect(kind, to, key, "example.com").unwrap();
    until(3.0, || {
        a.wait(0.01);
        match a.event() {
            Some(e) => {
                assert_eq!(e, NetEvent::Connected(s));
                true
            }
            None => false,
        }
    });
    s
}
fn listen(kind: Kind, ip: &str) -> (Net, SockId, SocketAddr) {
    let mut b = net();
    b.set_stream_keys(vec![[1; 32], KEY, [2; 32]]);
    let l = b.listen(kind, addr(ip)).unwrap();
    let to = b.local(l).unwrap();
    (b, l, to)
}
/// 两个 Net 要同时推进，因为 TLS 握手需要往返。
fn both(a: &mut Net, b: &mut Net) {
    a.wait(0.001);
    b.wait(0.001);
}
fn pair(kind: Kind, ip: &str) -> Pair {
    let (b, l, to) = listen(kind, ip);
    connect_via(b, l, to, kind)
}
fn connect_via(mut b: Net, l: SockId, to: SocketAddr, kind: Kind) -> Pair {
    let mut a = net();
    let sa = a.connect(kind, to, &KEY, "example.com").unwrap();
    assert!(!put(&mut a, sa, to, 0, &[0; 30]) && !a.tx.room(sa), "还没连上");
    until(3.0, || {
        both(&mut a, &mut b);
        a.event().is_some_and(|e| e == NetEvent::Connected(sa))
    });
    assert!(a.tx.room(sa) && put(&mut a, sa, to, 0, &packet(7, 0)));
    a.tx.flush();
    let mut sb = 0;
    let mut first = vec![];
    until(3.0, || {
        both(&mut a, &mut b);
        if let Some(e) = b.event() {
            let NetEvent::Accepted { sock, listener, remote } = e else { panic!("{e:?}") };
            assert!(listener == l && remote.ip() == to.ip());
            sb = sock;
        }
        take(&mut b, &mut |s, _, d| {
            assert_eq!(s, sb, "先有 Accepted 才有数据");
            first.push(d.to_vec());
        });
        !first.is_empty()
    });
    assert_eq!(first, [packet(7, 0)]);
    assert!(!put(&mut b, sb, to, 0, &[0; 30]) && !b.tx.room(sb), "未确认之前不能发送");
    b.confirm(sb);
    assert!(b.tx.room(sb));
    Pair { a, b, sa, sb }
}

fn exchange(p: &mut Pair, count: u64) {
    let any = addr(V4);
    let (mut sent, mut got) = ([0u64; 2], [0u64; 2]);
    until(8.0, || {
        for (i, (n, s)) in [(&mut p.a, p.sa), (&mut p.b, p.sb)].into_iter().enumerate() {
            while sent[i] < count && n.tx.room(s) {
                assert!(put(n, s, any, i, &packet(10 + i as u64, sent[i])));
                sent[i] += 1;
            }
            n.tx.flush();
            pull(n, 0.0005, |x, _, d| {
                assert!(x == s && d == packet(11 - i as u64, got[i]), "第 {} 个", got[i]);
                got[i] += 1;
            });
            assert_eq!(n.event(), None);
        }
        got == [count; 2]
    });
}

#[test]
fn stream_both_ways() {
    for kind in [Kind::Tcp, Kind::Tls] {
        for ip in loopbacks() {
            let mut p = pair(kind, ip);
            exchange(&mut p, 20_000);
            // 一方关闭，另一方得到通知；自己关闭的没有事件。
            p.a.close(p.sa);
            until(2.0, || {
                p.b.wait(0.01);
                assert!(p.b.recv().is_none());
                p.b.event().is_some_and(|e| e == NetEvent::Closed(p.sb))
            });
            p.a.wait(0.01);
            assert_eq!(p.a.event(), None);
            assert!(p.b.local(p.sb).is_none() && !p.b.tx.room(p.sb));
        }
    }
}

/// 写入之后不 flush 就关闭：内容仍然先发出，再结束。
#[test]
fn last_words() {
    for kind in [Kind::Tcp, Kind::Tls] {
        let mut p = pair(kind, V4);
        for i in 0..20 {
            assert!(put(&mut p.a, p.sa, addr(V4), 0, &packet(50, i)));
        }
        p.a.close(p.sa);
        let mut got = 0;
        until(2.0, || {
            pull(&mut p.b, 0.01, |_, _, d| {
                assert!(d == packet(50, got));
                got += 1;
            });
            p.b.event() == Some(NetEvent::Closed(p.sb))
        });
        assert_eq!(got, 20, "{kind:?}");
    }
}

/// 中间人：把两个方向的字节流切碎后转发。
fn chopper(to: SocketAddr, max: u64) -> SocketAddr {
    let l = TcpListener::bind(V4).unwrap();
    let at = l.local_addr().unwrap();
    std::thread::spawn(move || {
        let (x, _) = l.accept().unwrap();
        let y = TcpStream::connect(to).unwrap();
        for (mut from, mut to) in [(x.try_clone().unwrap(), y.try_clone().unwrap()), (y, x)] {
            to.set_nodelay(true).unwrap();
            std::thread::spawn(move || {
                let (mut r, mut b) = (Rng(max), [0; 4096]);
                while let Ok(n @ 1..) = from.read(&mut b) {
                    let mut d = &b[..n];
                    while !d.is_empty() {
                        let k = (1 + r.below(max) as usize).min(d.len());
                        if to.write_all(&d[..k]).is_err() {
                            return;
                        }
                        d = &d[k..];
                    }
                }
                let _ = to.shutdown(std::net::Shutdown::Write);
            });
        }
    });
    at
}
#[test]
fn chopped_streams() {
    for kind in [Kind::Tcp, Kind::Tls] {
        for (max, count) in [(1, 60), (50, 1500), (4000, 8000)] {
            let (b, l, to) = listen(kind, V4);
            let mut p = connect_via(b, l, chopper(to, max), kind);
            exchange(&mut p, count);
        }
    }
}

/// flush 把积压全部交给内核时，room 变回 true 却没有就绪事件；这时 wait 不能睡着。
#[test]
fn no_sleep_while_room() {
    for kind in [Kind::Tcp, Kind::Tls] {
        let mut p = pair(kind, V4);
        let (t, mut rounds, mut bytes) = (now(), 0, 0);
        while bytes < 20_000_000 {
            while p.a.tx.room(p.sa) {
                assert!(put(&mut p.a, p.sa, addr(V4), 0, &[1; 1400]));
                bytes += 1400;
            }
            p.a.tx.flush();
            pull(&mut p.b, 0.0, |_, _, _| {});
            p.a.wait(0.2);
            rounds += 1;
        }
        assert!(now() - t < 2.0, "{rounds} 轮用了 {:.1} 秒", now() - t);
    }
}

/// 对方不收时积压有上限，room 变为 false；对方恢复之后 room 恢复，内容不缺不乱。
#[test]
fn backlog() {
    for kind in [Kind::Tcp, Kind::Tls] {
        let mut p = pair(kind, V4);
        let any = addr(V4);
        let (mut sent, mut full, mut stop) = (0, 0.0, 0);
        until(5.0, || {
            // 不理会 room，一直写到 slot 拒绝为止。
            while put(&mut p.a, p.sa, any, 0, &packet(20, sent)) {
                sent += 1;
            }
            assert!(!p.a.tx.room(p.sa));
            p.a.tx.flush();
            p.a.wait(0.001);
            if sent != stop {
                (stop, full) = (sent, now());
            }
            now() - full > 0.3
        });
        let mut got = 0;
        until(5.0, || {
            pull(&mut p.b, 0.001, |_, _, d| {
                assert!(d == packet(20, got), "第 {got} 个");
                got += 1;
            });
            p.a.wait(0.0);
            got == sent
        });
        assert!(p.a.tx.room(p.sa));
        exchange(&mut p, 1000);
    }
}

/// 密钥不对、内容是垃圾、什么也不发：TCP 上一个字节都不回，也没有事件，都不提早关闭。
#[test]
fn silent_to_strangers() {
    let (mut b, _, to) = listen(Kind::Tcp, V4);
    let mut a = net();
    let wrong = dial(&mut a, Kind::Tcp, to, &[9; 32]);
    assert!(put(&mut a, wrong, to, 0, &[1; 100]));
    a.tx.flush();
    let mut r = Rng(4);
    let mut probes: Vec<TcpStream> = (0..12)
        .map(|i| {
            let mut s = TcpStream::connect(to).unwrap();
            let junk: Vec<u8> = (0..[0, 49, 50, 1000][i % 4]).map(|_| r.next() as u8).collect();
            s.write_all(if i == 11 { b"GET / HTTP/1.1\r\nHost: a\r\nUser-Agent: curl/8.5.0\r\n\r\n" } else { &junk }).unwrap();
            s.set_nonblocking(true).unwrap();
            s
        })
        .collect();
    let t = now();
    while now() - t < 3.0 {
        b.wait(0.02);
        assert!(b.event().is_none() && b.recv().is_none());
        for s in &mut probes {
            assert_eq!(s.read(&mut [0; 100]).unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
        }
    }
}

/// 准许应答：能发了，但期限到了照样关闭；其间得到确认的一直留着。
#[test]
fn admitted_for_a_while() {
    for kind in [Kind::Tcp, Kind::Tls] {
        let (mut b, _, to) = listen(kind, V4);
        let mut a = net();
        let dials: Vec<SockId> = (0..2).map(|_| a.connect(kind, to, &KEY, "").unwrap()).collect();
        let mut up = 0;
        until(3.0, || {
            both(&mut a, &mut b);
            up += matches!(a.event(), Some(NetEvent::Connected(_))) as u32;
            up == 2
        });
        for s in &dials {
            assert!(put(&mut a, *s, to, 0, &packet(60, 0)));
        }
        a.tx.flush();
        let mut got = vec![];
        until(3.0, || {
            both(&mut a, &mut b);
            while b.event().is_some() {}
            take(&mut b, &mut |s, _, _| got.push(s));
            got.len() == 2
        });
        let t = now();
        for s in &got {
            assert!(!put(&mut b, *s, to, 0, &packet(61, 0)));
            b.admit(*s, t + 0.5);
            b.admit(*s, t + 9.0); // 不能续期
            assert!(b.tx.room(*s) && put(&mut b, *s, to, 0, &packet(61, 0)));
        }
        b.tx.flush();
        let mut back = 0;
        until(0.45, || {
            both(&mut a, &mut b);
            take(&mut a, &mut |_, _, d| {
                assert!(d == packet(61, 0));
                back += 1;
            });
            back == 2
        });
        b.confirm(got[0]);
        until(2.0, || {
            b.wait(1.0);
            b.event() == Some(NetEvent::Closed(got[1]))
        });
        assert!((0.5..2.0).contains(&(now() - t)) && !put(&mut b, got[1], to, 0, &packet(61, 1)));
        assert!(put(&mut b, got[0], to, 0, &packet(61, 1)));
    }
}

/// 通过了流认证但一直没有确认，或者上层主动关闭：同样不发送任何字节。
#[test]
fn never_confirmed() {
    let (mut b, _, to) = listen(Kind::Tcp, V4);
    // 录下一条合法连接的开头，由别人重放。
    let relay = TcpListener::bind(V4).unwrap();
    let mut a = net();
    let s = a.connect(Kind::Tcp, relay.local_addr().unwrap(), &KEY, "").unwrap();
    let (mut tap, _) = relay.accept().unwrap();
    until(2.0, || {
        a.wait(0.01);
        a.event() == Some(NetEvent::Connected(s))
    });
    assert!(put(&mut a, s, to, 0, &packet(1, 1)));
    a.tx.flush();
    let mut tape = vec![0; 4096];
    std::thread::sleep(Duration::from_millis(20));
    let n = tap.read(&mut tape).unwrap();
    let mut thief = TcpStream::connect(to).unwrap();
    thief.write_all(&tape[..n]).unwrap();
    let mut sock = 0;
    let mut got = 0;
    until(2.0, || {
        b.wait(0.01);
        if let Some(NetEvent::Accepted { sock: s, .. }) = b.event() {
            sock = s;
        }
        take(&mut b, &mut |s, _, d| {
            assert!(s == sock && d == packet(1, 1));
            got += 1;
        });
        got == 1
    });
    assert!(!put(&mut b, sock, to, 0, &[0; 30]));
    b.close(sock);
    b.confirm(sock);
    assert!(!put(&mut b, sock, to, 0, &[0; 30]));
    b.tx.flush();
    thief.set_nonblocking(true).unwrap();
    for _ in 0..10 {
        b.wait(0.02);
        assert_eq!(b.event(), None);
    }
    assert_eq!(thief.read(&mut [0; 10]).unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
}

/// 流中途被改动：长度变得不合法。双方都不立即关闭。
#[test]
fn tampered_stream() {
    let (b, l, to) = listen(Kind::Tcp, V4);
    let relay = TcpListener::bind(V4).unwrap();
    let at = relay.local_addr().unwrap();
    let tap = std::thread::spawn(move || {
        let (x, _) = relay.accept().unwrap();
        let y = TcpStream::connect(to).unwrap();
        let (mut p, mut q) = (x.try_clone().unwrap(), y.try_clone().unwrap());
        std::thread::spawn(move || std::io::copy(&mut p, &mut q));
        let (mut p, mut q) = (y.try_clone().unwrap(), x);
        std::thread::spawn(move || std::io::copy(&mut p, &mut q));
        y
    });
    let mut p = connect_via(b, l, at, Kind::Tcp);
    exchange(&mut p, 100);
    let mut y = tap.join().unwrap();
    y.write_all(&[0xff; 4000]).unwrap(); // 插进一段，此后的长度全是乱的
    let mut n = 0;
    until(3.0, || {
        pull(&mut p.b, 0.01, |_, _, _| n += 1);
        p.b.event() == Some(NetEvent::Closed(p.sb))
    });
    assert!(n < 10);
    // 上层已经不能用了，但连接还没有关。
    assert!(!put(&mut p.b, p.sb, to, 0, &[0; 30]));
    y.set_nonblocking(true).unwrap();
    p.b.wait(0.05);
    assert_eq!(y.read(&mut [0; 10]).unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
}

/// 用普通的 TLS 客户端探测，返回它看到的全部内容，以及是否正常结束。
fn probe(b: &mut Net, to: SocketAddr, alpn: &[&[u8]], parts: &[&[u8]]) -> (Vec<u8>, bool) {
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(anyone::Anyone))
        .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    let c = rustls::ClientConnection::new(Arc::new(cfg), "example.com".try_into().unwrap()).unwrap();
    let s = TcpStream::connect(to).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
    let parts: Vec<Vec<u8>> = parts.iter().map(|p| p.to_vec()).collect();
    let h = std::thread::spawn(move || {
        let mut t = rustls::StreamOwned::new(c, s);
        for p in parts {
            t.write_all(&p).unwrap();
            std::thread::sleep(Duration::from_millis(30));
        }
        let (mut out, t0) = (vec![], now());
        let clean = t.read_to_end(&mut out).is_ok() && now() - t0 < 1.5;
        // 应答之后随即关闭写方向，不等到期限。
        let t0 = now();
        let end = t.sock.read(&mut [0; 10]);
        (out, clean && matches!(end, Ok(0)) && now() - t0 < 0.8)
    });
    while !h.is_finished() {
        b.wait(0.01);
        assert!(b.event().is_none() && b.recv().is_none());
    }
    h.join().unwrap()
}
mod anyone {
    use rustls::client::danger::*;
    use rustls::pki_types::*;
    use rustls::{DigitallySignedStruct, Error, SignatureScheme};
    #[derive(Debug)]
    pub struct Anyone;
    impl ServerCertVerifier for Anyone {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> Result<ServerCertVerified, Error> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms.supported_schemes()
        }
    }
}

#[test]
fn tls_looks_like_a_web_server() {
    let (mut b, _, to) = listen(Kind::Tls, V4);
    let long = [b"GET /a HTTP/1.1\r\nHost: example.com\r\nCookie: ".to_vec(), vec![b'x'; 3000], b"\r\n\r\n".to_vec()].concat();
    let web: [&[u8]; 2] = [b"h2", b"http/1.1"];
    for (parts, want) in [
        (&[&b"GET / HTTP/1.1\r\n\r\n"[..]][..], "404 Not Found"),
        (&[&b"GET /robots.txt HT"[..], b"TP/1.1\r\nHost: example.com\r\nUser-Agent: curl/8.5.0\r\n", b"Accept: */*\r\n\r\n"][..], "404 Not Found"),
        (&[&long[..]][..], "404 Not Found"),
        // 与流的开头一样长或更短的，应答的内容和快慢都相同。
        (&[&[0xa5; 200][..]][..], "400 Bad Request"),
        (&[&[0xa5; 50][..]][..], "400 Bad Request"),
        (&[&[0xa5; 49][..]][..], "400 Bad Request"),
        (&[&[0xa5; 1][..]][..], "400 Bad Request"),
        (&[&b"GET / HTTP/1.1\r\nA: "[..], &[b'x'; 9000][..]][..], "431 Request Header Fields Too Large"),
        // 正文比请求头长得多：应答不能因此作废。
        (&[&b"POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 40000\r\n\r\n"[..], &[b'z'; 40_000][..]][..], "404 Not Found"),
    ] {
        let (out, clean) = probe(&mut b, to, &web, parts);
        let s = String::from_utf8_lossy(&out);
        assert!(clean && s.starts_with(&format!("HTTP/1.1 {want}\r\n")) && s.ends_with(" GMT\r\n\r\n"), "{want} {clean} {s}");
    }
    // 不是 TLS：rustls 给出警报后关闭。
    let mut s = TcpStream::connect(to).unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n").unwrap();
    s.set_read_timeout(Some(Duration::from_millis(1))).unwrap();
    let mut out = vec![];
    until(3.0, || {
        b.wait(0.01);
        assert!(b.event().is_none());
        s.read_to_end(&mut out).is_ok()
    });
    assert_eq!(out[0], 21, "应当是 TLS 警报：{out:?}");
}

#[test]
fn tls_wrong_key() {
    let (mut b, _, to) = listen(Kind::Tls, V4);
    let mut a = net();
    let s = a.connect(Kind::Tls, to, &[9; 32], "").unwrap();
    until(3.0, || {
        both(&mut a, &mut b);
        a.event() == Some(NetEvent::Connected(s))
    });
    assert!(put(&mut a, s, to, 0, &[1; 100]));
    a.tx.flush();
    // 发起方收到的是一个网页，而不是流的开头。
    until(3.0, || {
        both(&mut a, &mut b);
        assert!(a.recv().is_none() && b.recv().is_none() && b.event().is_none());
        a.event() == Some(NetEvent::Closed(s))
    });
}

#[test]
fn connect_fails() {
    let mut a = net();
    let port = TcpListener::bind(V4).unwrap().local_addr().unwrap();
    for kind in [Kind::Tcp, Kind::Tls] {
        // 有的系统立即返回错误，有的稍后报告。
        let Ok(s) = a.connect(kind, port, &KEY, "") else { continue };
        until(3.0, || {
            a.wait(0.01);
            a.event() == Some(NetEvent::Closed(s))
        });
        assert!(a.local(s).is_none());
    }
    assert!(a.connect(Kind::Udp, port, &KEY, "").is_err() && a.listen(Kind::Raw, port).is_err());
    assert!(a.connect(Kind::Tls, port, &KEY, "不是 域名").is_err());
}

/// 原始 IP 承载：每个套接字都收到本机的一份，IP 头已剥掉。
#[cfg(target_os = "linux")]
#[test]
fn raw_ip() {
    let mut a = net();
    for proto in [0, 1, 6, 17, 58, 255] {
        assert!(a.open_raw(false, proto).is_err());
    }
    let sa = match a.open_raw(false, 253) {
        Ok(s) => s,
        Err(e) => return eprintln!("没有权限，跳过：{e}"),
    };
    let mut b = net();
    let (sb, udp) = (b.open_raw(false, 253).unwrap(), b.open_udp(addr(V4)).unwrap());
    let (to, udp_at) = (addr("127.0.0.1:77"), b.local(udp).unwrap());
    let helper = a.open_udp(addr(V4)).unwrap();
    // 与 UDP 交替收：两种套接字共用一张描述表。
    let mut got = HashMap::from([(sb, 0), (udp, 0)]);
    for i in 0..300 {
        assert!(put(&mut a, sa, to, 0, &packet(40, i)) && put(&mut a, helper, udp_at, 1, &packet(40, i)));
        if i % 50 == 49 {
            a.tx.flush();
            until(2.0, || {
                pull(&mut b, 0.01, |s, from, d| {
                    let n = got.get_mut(&s).unwrap();
                    assert!(d == packet(40, *n), "第 {n} 个");
                    assert!(s == udp || from == addr("127.0.0.1:0"));
                    *n += 1;
                });
                got.values().all(|n| *n == i + 1)
            });
        }
    }
    assert_eq!(a.tx.stats.other + a.tx.stats.unreachable + a.tx.stats.full, 0);
}

/// 对方在一帧的中间断开：之前的完整帧照常交付，然后才是 Closed。
#[test]
fn cut_in_the_middle() {
    let (b, l, to) = listen(Kind::Tcp, V4);
    let relay = TcpListener::bind(V4).unwrap();
    let at = relay.local_addr().unwrap();
    std::thread::spawn(move || {
        let ((mut x, _), mut y) = (relay.accept().unwrap(), TcpStream::connect(to).unwrap());
        let mut left = 40_000;
        let mut b = [0; 1000];
        while left > 0 {
            let n = x.read(&mut b[..left.min(1000)]).unwrap();
            y.write_all(&b[..n]).unwrap();
            left -= n;
        }
    });
    let mut p = connect_via(b, l, at, Kind::Tcp);
    let mut sent = 0;
    while sent < 100 {
        assert!(put(&mut p.a, p.sa, to, 0, &packet(30, sent)));
        sent += 1;
    }
    p.a.tx.flush();
    p.a.wait(0.0);
    p.a.tx.flush();
    let mut got = 0;
    until(3.0, || {
        p.a.wait(0.0);
        pull(&mut p.b, 0.01, |_, _, d| {
            assert!(d == packet(30, got));
            got += 1;
        });
        p.b.event() == Some(NetEvent::Closed(p.sb))
    });
    assert!((25..80).contains(&got), "{got}");
}

/// 大量不出声的连接占不满：最早的被关掉，合法的照常接入。
#[test]
fn crowd_of_strangers() {
    let (mut b, l, to) = listen(Kind::Tcp, V4);
    let mut crowd = vec![];
    for i in 0..400 {
        crowd.push(TcpStream::connect(to).unwrap());
        // 一轮接入 16 条；macOS 最多只替我们攒 128 条。
        if i % 10 == 9 {
            b.wait(0.0);
        }
    }
    (0..30).for_each(|_| b.wait(0.001));
    let closed = crowd.iter_mut().map(|s| {
        s.set_nonblocking(true).unwrap();
        matches!(s.read(&mut [0]), Ok(0))
    });
    let closed: Vec<bool> = closed.collect();
    assert!(closed[..100].iter().all(|c| *c) && !closed[200..].iter().any(|c| *c), "{closed:?}");
    let mut p = connect_via(b, l, to, Kind::Tcp);
    exchange(&mut p, 100);
}

/// 很多人同时发起 TLS 握手：轮流计算，都能完成。
#[test]
fn many_handshakes() {
    let (mut b, _, to) = listen(Kind::Tls, V4);
    let client = std::thread::spawn(move || {
        let mut a = net();
        let mut left: Vec<SockId> = (0..150).map(|_| a.connect(Kind::Tls, to, &KEY, "a.example").unwrap()).collect();
        until(10.0, || {
            a.wait(0.01);
            while let Some(e) = a.event() {
                let NetEvent::Connected(s) = e else { panic!("{e:?}") };
                left.retain(|x| *x != s);
            }
            left.is_empty()
        });
    });
    while !client.is_finished() {
        b.wait(0.01);
    }
    client.join().unwrap();
}

/// 用户给的证书文件：能用的照用，读不出来的报错。
#[test]
fn certificate_files() {
    let dir = std::env::temp_dir().join(format!("wwg-cert-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (cert, key) = (dir.join("c.pem"), dir.join("k.pem"));
    let k = rcgen::generate_simple_self_signed(vec!["example.com".into()]).unwrap();
    std::fs::write(&cert, pem("CERTIFICATE", k.cert.der())).unwrap();
    std::fs::write(&key, pem("PRIVATE KEY", &k.signing_key.serialize_der())).unwrap();
    let mut b = Net::new(NetOpts { cert: Some((cert.clone(), key.clone())), ..Default::default() }).unwrap();
    b.set_stream_keys(vec![KEY]);
    let l = b.listen(Kind::Tls, addr(V4)).unwrap();
    let to = b.local(l).unwrap();
    // 严格校验时，自签名证书通不过。
    let mut a = Net::new(NetOpts { verify: true, ..Default::default() }).unwrap();
    let s = a.connect(Kind::Tls, to, &KEY, "example.com").unwrap();
    until(3.0, || {
        both(&mut a, &mut b);
        a.event() == Some(NetEvent::Closed(s))
    });
    let mut p = connect_via(b, l, to, Kind::Tls);
    exchange(&mut p, 100);
    std::fs::write(&key, "x").unwrap();
    let e = Net::new(NetOpts { cert: Some((cert, key)), ..Default::default() }).unwrap().listen(Kind::Tls, addr(V4)).unwrap_err();
    assert!(e.to_string().contains("k.pem"), "{e}");
    std::fs::remove_dir_all(dir).unwrap();
}

/// 自己生成的证书存盘之后一直用同一张；一个文件里同时有证书和私钥。
#[test]
fn own_certificate_is_kept() {
    let file = std::env::temp_dir().join(format!("wwg-own-{}.pem", std::process::id()));
    std::fs::write(&file, wwg_carrier::self_signed(&["vpn.example.com".into()]).unwrap()).unwrap();
    let mut seen = vec![];
    for _ in 0..2 {
        let mut b = Net::new(NetOpts { cert: Some((file.clone(), file.clone())), ..Default::default() }).unwrap();
        b.set_stream_keys(vec![KEY]);
        let l = b.listen(Kind::Tls, addr(V4)).unwrap();
        let to = b.local(l).unwrap();
        let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(anyone::Anyone))
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let mut c = rustls::ClientConnection::new(Arc::new(cfg), "a.example".try_into().unwrap()).unwrap();
        let mut s = TcpStream::connect(to).unwrap();
        s.set_nonblocking(true).unwrap();
        until(3.0, || {
            let _ = c.complete_io(&mut s);
            b.wait(0.001);
            !c.is_handshaking()
        });
        seen.push(c.peer_certificates().unwrap().to_vec());
        exchange(&mut connect_via(b, l, to, Kind::Tls), 100);
    }
    assert!(seen[0] == seen[1] && seen[0].len() == 1);
    std::fs::remove_file(file).unwrap();
}

/// 给了域名就在 ClientHello 里写上，小写、末尾没有点；没有域名时不写，与浏览器访问地址时一样。
#[test]
fn server_name() {
    let l = TcpListener::bind(V4).unwrap();
    let to = l.local_addr().unwrap();
    let mut a = net();
    for (sni, want) in [("VPN.Example.com.", Some("vpn.example.com")), ("", None), ("192.0.2.1", None)] {
        a.connect(Kind::Tls, to, &KEY, sni).unwrap();
        a.wait(0.1);
        let (mut s, _) = l.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_millis(5))).unwrap();
        let (mut hello, mut raw) = (rustls::server::Acceptor::default(), vec![]);
        until(2.0, || {
            a.wait(0.0);
            let mut b = [0; 4096];
            let n = s.read(&mut b).unwrap_or(0);
            raw.extend_from_slice(&b[..n]);
            hello.read_tls(&mut &b[..n]).unwrap();
            hello.accept().unwrap().is_some_and(|h| {
                assert_eq!(h.client_hello().server_name(), want);
                true
            })
        });
        assert!(want.is_none_or(|w| raw.windows(w.len()).any(|x| x == w.as_bytes())), "大小写");
    }
}
fn pem(label: &str, der: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in der.chunks(3) {
        let v = (0..3).fold(0u32, |v, i| v << 8 | *c.get(i).unwrap_or(&0) as u32);
        (0..4).for_each(|i| s.push(if i <= c.len() { T[(v >> (18 - 6 * i)) as usize & 63] as char } else { '=' }));
    }
    let lines: Vec<&str> = s.as_bytes().chunks(64).map(|l| std::str::from_utf8(l).unwrap()).collect();
    format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", lines.join("\n"))
}
