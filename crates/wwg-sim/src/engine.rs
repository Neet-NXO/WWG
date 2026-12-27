//! 转发：每个方向一个收包线程和一个发包线程。收包线程算出每个包的去向，发包线程到时写出。
//! 收包时刻要准，因此不能和写出（会一路走完内核的收包流程）放在同一个线程里。
use crate::shape::{Fate, Gate, Shape};
use crate::sys::precise_timers;
use serde_json::{Value, json};
use std::cmp::Ordering as Order;
use std::collections::BinaryHeap;
use std::fs::File;
use std::io::{self, ErrorKind, Read, Write};
use std::sync::atomic::{AtomicU64, Ordering::*};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, SyncSender, TrySendError, channel, sync_channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use wwg_base::now;

/// 每个包的缓冲。网卡 MTU 不能超过它。
const SIZE: usize = 2048;
/// 一个方向上最多同时留住多少个包，约 256 MB。
const HELD: usize = 1 << 17;
/// 两个线程之间最多积压多少个包。发包线程至少每 10 ms 取一次。
const QUEUE: usize = 1 << 16;
const NAP: u64 = 10_000_000;

/// 时长的分布，对数刻度，每一倍分 16 格，误差约 3%。
struct Hist([AtomicU64; 448]);
impl Hist {
    fn add(&self, sec: f64) {
        self.0[Self::slot((sec * 1e6) as u64)].fetch_add(1, Relaxed);
    }
    fn slot(us: u64) -> usize {
        if us < 16 {
            return us as usize;
        }
        let e = 63 - us.min((1 << 31) - 1).leading_zeros() as usize;
        (e - 3) * 16 + (us.min((1 << 31) - 1) >> (e - 4)) as usize % 16
    }
    /// 格子的中点，微秒。
    fn middle(i: usize) -> f64 {
        if i < 16 { i as f64 } else { (16.5 + (i % 16) as f64) * (1u64 << (i / 16 - 1)) as f64 }
    }
    /// 取出分位数，单位毫秒，然后清零。没有数据时为空。
    fn take(&self) -> Value {
        let n: Vec<u64> = self.0.iter().map(|x| x.swap(0, Relaxed)).collect();
        let total: u64 = n.iter().sum();
        let at = |q: f64| {
            let mut left = (q * total as f64).ceil() as u64;
            let i = n.iter().position(|&x| {
                left = left.saturating_sub(x);
                x > 0 && left == 0
            });
            Self::middle(i.unwrap_or(0)) / 1e3
        };
        if total == 0 { Value::Null } else { json!({"p50": at(0.5), "p90": at(0.9), "p99": at(0.99), "max": at(1.0)}) }
    }
}

struct Side {
    shape: Mutex<Shape>,
    /// shape 每改一次加一，收包线程据此决定要不要重新读取，平时不加锁。
    version: AtomicU64,
    delay: AtomicU64, // 纳秒
    /// 断开过几次。包带着进来时的次数，与现在不同就丢掉；只看现在是否断开，会漏掉很快恢复的情况。
    cuts: AtomicU64,
    received: AtomicU64,
    forwarded: AtomicU64,
    bytes: AtomicU64,
    overflow: AtomicU64,
    lost: AtomicU64,
    dropped: AtomicU64,
    flows: AtomicU64,
    queue: Hist,
    late: Hist,
}
impl Side {
    fn new() -> Arc<Side> {
        let n = || AtomicU64::new(0);
        let h = || Hist([const { AtomicU64::new(0) }; 448]);
        Arc::new(Side {
            shape: Default::default(),
            version: n(),
            delay: n(),
            cuts: n(),
            received: n(),
            forwarded: n(),
            bytes: n(),
            overflow: n(),
            lost: n(),
            dropped: n(),
            flows: n(),
            queue: h(),
            late: h(),
        })
    }
    fn set(&self, s: Shape) {
        let mut shape = self.shape.lock().unwrap();
        self.cuts.fetch_add((s.cut && !shape.cut) as u64, Relaxed);
        self.delay.store((s.delay * 1e9) as u64, Relaxed);
        *shape = s;
        self.version.fetch_add(1, Release);
    }
    fn stats(&self) -> Value {
        let v = |x: &AtomicU64| x.load(Relaxed);
        json!({
            "received": v(&self.received), "forwarded": v(&self.forwarded), "bytes": v(&self.bytes),
            "overflow": v(&self.overflow), "lost": v(&self.lost), "cut": v(&self.dropped), "flows": v(&self.flows),
            "queue_ms": self.queue.take(), "late_ms": self.late.take(),
        })
    }
}

type Block = Box<[u8; SIZE]>;
struct Packet {
    /// 离开队列和到达的时刻，纳秒。
    out: u64,
    at: u64,
    order: u64,
    cuts: u64,
    len: usize,
    data: Block,
}
// 堆顶是最早到期的包；同一时刻先进先出。
impl Ord for Packet {
    fn cmp(&self, o: &Self) -> Order {
        (o.at, o.order).cmp(&(self.at, self.order))
    }
}
impl PartialOrd for Packet {
    fn partial_cmp(&self, o: &Self) -> Option<Order> {
        Some(self.cmp(o))
    }
}
impl PartialEq for Packet {
    fn eq(&self, o: &Self) -> bool {
        self.cmp(o).is_eq()
    }
}
impl Eq for Packet {}

/// 收包线程交给发包线程的。
enum Item {
    Packet(Packet),
    /// 从这一时刻（纳秒）起，还排着队的包要排的时间乘以这个倍数。
    Stretch(u64, f64),
}
fn accept(heap: &mut BinaryHeap<Packet>, item: Item) {
    match item {
        Item::Packet(p) => heap.push(p),
        Item::Stretch(t, k) => {
            let mut all = std::mem::take(heap).into_vec();
            for p in &mut all {
                let wait = p.out.saturating_sub(t);
                let new = (wait as f64 * k) as u64;
                (p.out, p.at) = (p.out - wait + new, p.at - wait + new);
            }
            *heap = all.into();
        }
    }
}

/// 缓冲由收包线程按需申请，用完经 free 送回，因此稳定后不再申请内存。
fn receive(mut from: File, tx: SyncSender<Item>, free: Receiver<Block>, s: &Side, mut gate: Gate) -> io::Error {
    let (mut seen, mut shape, mut cuts) = (0, Shape::default(), 0);
    let mut spare: Vec<Block> = Vec::with_capacity(1);
    let (mut made, mut order) = (0, 0);
    let mut waste = [0; SIZE];
    loop {
        let mut block = spare.pop().or_else(|| free.try_recv().ok());
        if block.is_none() && made < HELD {
            made += 1;
            block = Some(Box::new([0; SIZE]));
        }
        let buf = block.as_deref_mut().unwrap_or(&mut waste);
        let n = match from.read(buf) {
            Ok(0) => return ErrorKind::UnexpectedEof.into(),
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::Interrupted => {
                spare.extend(block);
                continue;
            }
            Err(e) => return e,
        };
        let t = now();
        s.received.fetch_add(1, Relaxed);
        let version = s.version.load(Acquire);
        if version != seen {
            let (old, latest) = (shape, s.shape.lock().unwrap());
            (seen, shape) = (version, *latest);
            if cuts != s.cuts.load(Relaxed) {
                cuts = s.cuts.load(Relaxed);
                gate.clear();
            }
            drop(latest);
            let k = gate.change(t, &old, &shape);
            if k != 1.0 && tx.send(Item::Stretch((t * 1e9) as u64, k)).is_err() {
                return ErrorKind::BrokenPipe.into();
            }
        }
        let fate = gate.admit(t, &buf[..n], &shape);
        s.flows.store(gate.count, Relaxed);
        let miss = match fate {
            Fate::Pass(out) => {
                s.queue.add(out - t);
                order += 1;
                let Some(data) = block.take() else {
                    s.overflow.fetch_add(1, Relaxed);
                    continue;
                };
                let p = Packet { out: (out * 1e9) as u64, at: ((out + shape.delay) * 1e9) as u64, order, cuts, len: n, data };
                match tx.try_send(Item::Packet(p)) {
                    Ok(()) => continue,
                    Err(TrySendError::Full(Item::Packet(p))) => block = Some(p.data),
                    Err(_) => return ErrorKind::BrokenPipe.into(),
                }
                &s.overflow
            }
            Fate::Overflow => &s.overflow,
            Fate::Lost => &s.lost,
            Fate::Cut => &s.dropped,
        };
        miss.fetch_add(1, Relaxed);
        spare.extend(block);
    }
}

fn transmit(mut to: File, rx: Receiver<Item>, free: Sender<Block>, s: &Side) {
    precise_timers();
    let mut heap = BinaryHeap::with_capacity(4096);
    loop {
        rx.try_iter().for_each(|x| accept(&mut heap, x));
        let t = (now() * 1e9) as u64;
        let Some(next) = heap.peek().map(|p: &Packet| p.at) else {
            match rx.recv() {
                Ok(x) => accept(&mut heap, x),
                Err(_) => return,
            }
            continue;
        };
        if next > t {
            let wait = (next - t).min(NAP);
            // 之后才到的包至少要再过传播时延才到期，在此之前不必为它们醒来。
            let nap = wait.min(s.delay.load(Relaxed));
            if nap == wait || nap > 200_000 {
                std::thread::sleep(Duration::from_nanos(nap));
                continue;
            }
            match rx.recv_timeout(Duration::from_nanos(wait)) {
                Ok(x) => accept(&mut heap, x),
                Err(RecvTimeoutError::Timeout) => {}
                Err(_) => return,
            }
            continue;
        }
        let p = heap.pop().expect("刚看过堆顶");
        // 断开时，路上的包也收不到。网卡没有启用时写入会失败，同样算断开。
        let ok = p.cuts == s.cuts.load(Relaxed) && to.write(&p.data[..p.len]).is_ok();
        if ok {
            s.late.add((t - p.at) as f64 * 1e-9);
            s.forwarded.fetch_add(1, Relaxed);
            s.bytes.fetch_add(p.len as u64, Relaxed);
        } else {
            s.dropped.fetch_add(1, Relaxed);
        }
        let _ = free.send(p.data);
    }
}

/// 正在运行的链路。0 为从第一个网卡到第二个，1 为反方向。
pub struct Engine([Arc<Side>; 2]);
impl Engine {
    /// 两个方向的丢包过程相互独立。
    pub fn start(ends: [File; 2], shapes: [Shape; 2], seed: u64, per_flow: bool) -> io::Result<Engine> {
        let e = Engine([Side::new(), Side::new()]);
        e.set(shapes);
        for i in 0..2 {
            let (from, to) = (ends[i].try_clone()?, ends[1 - i].try_clone()?);
            let seed = seed.wrapping_add(1).wrapping_mul(7919).wrapping_add(i as u64 * 104_729);
            let gate = Gate::new(per_flow, seed);
            let (tx, rx) = sync_channel(QUEUE);
            let (give, free) = channel();
            let (a, b) = (e.0[i].clone(), e.0[i].clone());
            std::thread::spawn(move || transmit(to, rx, give, &b));
            std::thread::spawn(move || {
                eprintln!("读取网卡失败：{}", receive(from, tx, free, &a, gate));
                std::process::exit(1);
            });
        }
        Ok(e)
    }
    pub fn set(&self, shapes: [Shape; 2]) {
        self.0[0].set(shapes[0]);
        self.0[1].set(shapes[1]);
    }
    /// 计数从启动时算起；时延分布只含上次调用之后的包。
    pub fn stats(&self) -> Value {
        json!({"ab": self.0[0].stats(), "ba": self.0[1].stats()})
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixDatagram;
    use std::time::Instant;

    /// 用一对数据报套接字代替网卡，不需要权限。返回两端和引擎。
    fn wire(shape: Shape, per_flow: bool) -> (UnixDatagram, UnixDatagram, Engine) {
        let (a, x) = UnixDatagram::pair().unwrap();
        let (b, y) = UnixDatagram::pair().unwrap();
        for s in [&a, &b] {
            s.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
        }
        let e = Engine::start([x, y].map(|s| File::from(OwnedFd::from(s))), [shape; 2], 1, per_flow).unwrap();
        (a, b, e)
    }
    /// 对方收到包时，发包线程可能还没来得及计数，因此最多等一秒。
    fn counts(e: &Engine, side: usize, want: [u64; 3]) {
        let s = &e.0[side];
        let get = || [&s.received, &s.forwarded, &s.dropped].map(|x| x.load(Relaxed));
        let end = Instant::now() + Duration::from_secs(1);
        while get() != want && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(get(), want);
    }

    #[test]
    fn hist_is_accurate() {
        for us in [0u64, 1, 15, 16, 17, 31, 32, 33, 1000, 25_000, 1 << 30] {
            let m = Hist::middle(Hist::slot(us));
            assert!((m - us as f64).abs() <= us as f64 * 0.032, "{us} {m}");
        }
        assert_eq!(Hist::slot(u64::MAX), 447);
        let h = Hist([const { AtomicU64::new(0) }; 448]);
        assert_eq!(h.take(), Value::Null);
        (1..=1000).for_each(|i| h.add(i as f64 * 1e-3));
        h.add(-1.0);
        h.add(f64::NAN);
        let q = h.take();
        for (k, v) in [("p50", 500.0), ("p90", 900.0), ("p99", 990.0), ("max", 1000.0)] {
            let x = q[k].as_f64().unwrap();
            assert!((x / v - 1.0).abs() < 0.04, "{k} {x}");
        }
        assert_eq!(h.take(), Value::Null);
    }

    /// 任何内容和长度都原样送到，次序不变，且不会提前。
    #[test]
    fn forwards_in_order_after_delay() {
        for per_flow in [false, true] {
            let (a, b, e) = wire(Shape { delay: 0.02, ..Default::default() }, per_flow);
            let mut rng = wwg_base::Rng(5);
            let sent: Vec<Vec<u8>> = (0..300).map(|i| (0..1 + i * 5).map(|_| rng.next() as u8).collect()).collect();
            let copy = sent.clone();
            let (tx, times) = channel::<Instant>();
            let t = std::thread::spawn(move || {
                let mut buf = [0; 4096];
                for x in &copy {
                    let n = b.recv(&mut buf).unwrap();
                    let took = times.recv().unwrap().elapsed().as_secs_f64();
                    assert!(buf[..n] == x[..], "内容或次序不对");
                    assert!(took >= 0.02, "提前到达：{took}");
                }
                b
            });
            for x in &sent {
                tx.send(Instant::now()).unwrap();
                assert_eq!(a.send(x).unwrap(), x.len());
            }
            let b = t.join().unwrap();
            counts(&e, 0, [300, 300, 0]);
            counts(&e, 1, [0; 3]);
            // 反方向
            b.send(b"back").unwrap();
            assert_eq!(a.recv(&mut [0; 9]).unwrap(), 4);
        }
    }

    #[test]
    fn same_moment_keeps_order() {
        let p = |at, order| Packet { out: at, at, order, cuts: 0, len: 0, data: Box::new([0; SIZE]) };
        let mut heap = BinaryHeap::from([p(5, 2), p(5, 1), p(4, 3), p(5, 4)]);
        assert_eq!(std::iter::from_fn(|| heap.pop()).map(|p| p.order).collect::<Vec<_>>(), [3, 1, 2, 4]);
    }

    /// 还有包在等着时，新来的、更早到期的包按时送出；时延改小后，后发的可以先到。
    #[test]
    fn earlier_packets_overtake() {
        let slow = Shape { delay: 0.3, ..Default::default() };
        let (a, b, e) = wire(slow, false);
        a.send(b"1").unwrap();
        std::thread::sleep(Duration::from_millis(20));
        e.set([Shape { delay: 0.0, ..slow }; 2]);
        let mut x = [0; 1];
        let mut took: Vec<f64> = (0..15)
            .map(|_| {
                std::thread::sleep(Duration::from_millis(7));
                let t = Instant::now();
                a.send(b"2").unwrap();
                b.recv(&mut x).unwrap();
                assert_eq!(&x, b"2");
                t.elapsed().as_secs_f64()
            })
            .collect();
        took.sort_by(f64::total_cmp);
        assert!(took[7] < 0.0025, "{took:?}");
        b.recv(&mut x).unwrap();
        assert_eq!(&x, b"1");
    }

    #[test]
    fn cut_drops_packets_on_the_way() {
        let up = Shape { delay: 0.1, ..Default::default() };
        let (a, b, e) = wire(up, false);
        a.send(b"on the way").unwrap();
        std::thread::sleep(Duration::from_millis(20));
        e.set([Shape { cut: true, ..up }; 2]);
        a.send(b"arrives later").unwrap();
        std::thread::sleep(Duration::from_millis(150));
        e.set([up; 2]);
        a.send(b"ok").unwrap();
        let mut x = [0; 50];
        assert_eq!(b.recv(&mut x).unwrap(), 2);
        counts(&e, 0, [3, 1, 2]);
    }

    /// 断开片刻就恢复：之前排队和路上的包也都丢了，之后的包不必等它们。
    #[test]
    fn short_cut_drops_them_too() {
        let up = Shape { rate: 1e5, rate_buf: 1e6, delay: 0.05, ..Default::default() };
        let (a, b, e) = wire(up, false);
        for _ in 0..50 {
            a.send(&[1; 1000]).unwrap(); // 每个占用 10 ms
        }
        std::thread::sleep(Duration::from_millis(20));
        e.set([Shape { cut: true, ..up }; 2]);
        e.set([up; 2]);
        let t = Instant::now();
        a.send(&[2; 100]).unwrap();
        let mut x = [0; 2000];
        assert_eq!((b.recv(&mut x).unwrap(), x[0]), (100, 2));
        assert!(t.elapsed().as_secs_f64() < 0.3, "{:?}", t.elapsed());
        std::thread::sleep(Duration::from_millis(500));
        counts(&e, 0, [51, 1, 50]);
    }

    /// 运行中改变限速：排着队的包也按新速率送出，次序不变。
    #[test]
    fn queue_follows_a_new_rate() {
        for (old, new, want) in [(1e5, 1e6, 0.06), (1e6, 1e5, 0.6)] {
            let s = Shape { rate: old, rate_buf: 1e6, delay: 0.01, ..Default::default() };
            let (a, b, e) = wire(s, false);
            let start = Instant::now();
            (0..30).for_each(|i| assert_eq!(a.send(&[i; 1000]).unwrap(), 1000));
            std::thread::sleep(Duration::from_millis(1));
            e.set([Shape { rate: new, ..s }; 2]);
            (30..60).for_each(|i| assert_eq!(a.send(&[i; 1000]).unwrap(), 1000));
            let mut x = [0; 2000];
            let got: Vec<u8> = (0..60).map(|_| b.recv(&mut x).map(|_| x[0]).unwrap()).collect();
            let took = start.elapsed().as_secs_f64();
            assert!(got.is_sorted(), "{got:?}");
            // 60 个包都按新速率送出；改动之前的一两毫秒里可能多送或少送了几个。
            assert!((want * 0.85..want + 0.1).contains(&took), "{old} {new} {took}");
        }
    }

    /// 限速、丢包之后，每个包都有去向。
    #[test]
    fn every_packet_is_accounted_for() {
        let s = Shape { rate: 2.5e6, rate_buf: 30e3, delay: 0.005, loss: 0.1, burst: 3.0, ..Default::default() };
        let (a, b, e) = wire(s, false);
        let t = std::thread::spawn(move || {
            let (mut n, mut buf, start) = (0u64, [0; 2048], Instant::now());
            while b.recv(&mut buf).is_ok() {
                n += 1;
            }
            (n, start.elapsed().as_secs_f64() - 0.5)
        });
        // 按两倍于限速的速率发送
        let start = Instant::now();
        for i in 0..3000 {
            std::thread::sleep(Duration::from_micros(i * 200).saturating_sub(start.elapsed()));
            a.send(&[7; 1000]).unwrap();
        }
        let (n, took) = t.join().unwrap();
        let v = e.stats()["ab"].clone();
        let g = |k: &str| v[k].as_u64().unwrap();
        assert_eq!(g("received"), 3000);
        assert_eq!(g("forwarded"), n);
        assert_eq!(g("bytes"), n * 1000);
        assert_eq!(g("forwarded") + g("overflow") + g("lost"), 3000);
        assert!(g("overflow") > 100 && g("lost") > 50, "{v}");
        // 送达速率不超过上限；丢掉的包也占用了带宽。
        let sent = ((n + g("lost")) * 1000) as f64;
        assert!(sent <= 2.5e6 * took + 40e3, "{sent} 字节用了 {took} 秒");
        assert!(v["queue_ms"]["max"].as_f64().unwrap() <= 12.5, "{v}");
    }
}
