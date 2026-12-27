//! 虚拟时钟下，两个 Link 经模拟线路互传。只检查正确性和大致速率，精确的性能以真实收发的测速为准。
use super::*;
use std::cell::RefCell;
use std::collections::VecDeque;
use wwg_base::Rng;

const DT: f64 = 0.0005;

#[derive(Clone, Copy)]
struct Wire {
    rate: f64,   // 字节每秒
    delay: f64,  // 单程
    buffer: f64, // 缓冲，秒
    loss: f64,
    burst: f64, // 平均连丢几个
    down: (f64, f64),
    limit: usize, // 更长的包走不过去
    group: u32,
    shared: bool, // 与同组其他路径共用一个瓶颈
}
impl Wire {
    fn new(mbps: f64, rtt: f64, loss: f64) -> Wire {
        Wire {
            rate: mbps * 125e3,
            delay: rtt / 2.0,
            buffer: rtt.max(0.02),
            loss,
            burst: 1.0,
            down: (f64::MAX, 0.0),
            limit: usize::MAX,
            group: 0,
            shared: false,
        }
    }
}
#[derive(Default)]
struct Pipe {
    free: f64, // 瓶颈何时发完手上的
    bad: bool,
    last: f64, // 上一个包何时发出
    q: VecDeque<(f64, u8, u64, Vec<u8>)>,
}
struct Net {
    wires: Vec<Wire>,
    pipes: [Vec<Pipe>; 2], // 两个方向
    rng: Rng,
    t: f64,
    beats: [Vec<f64>; 2], // 策略包和反馈各在何时发出
}
impl Net {
    fn send(&mut self, dir: usize, path: u16, class: u8, pn: u64, body: &[u8]) {
        let (w, t) = (self.wires[path as usize], self.t);
        if class == 1 && dir == (body[0] == FEEDBACK) as usize && matches!(body[0], POLICY | FEEDBACK) {
            self.beats[dir].push(t);
        }
        let main = if w.shared { self.wires.iter().position(|x| x.group == w.group).unwrap() } else { path as usize };
        let p = &mut self.pipes[dir][path as usize];
        // 两状态丢包模型，平均丢包率为 loss，每串平均 burst 个。
        let leave = 1.0 / w.burst;
        let enter = w.loss * leave / (1.0 - w.loss);
        // 隔了一阵才来的包不会还在同一串里。只按包数算的话，停发后每半秒一个包，一串能连丢好几秒。
        if t - std::mem::replace(&mut p.last, t) > 0.02 {
            p.bad = w.burst > 1.0 && self.rng.unit() < w.loss;
        }
        p.bad = if p.bad && w.burst > 1.0 { self.rng.unit() > leave } else { self.rng.unit() < if w.burst > 1.0 { enter } else { w.loss } };
        let lost = p.bad || (t >= w.down.0 && t < w.down.1) || body.len() > w.limit;
        let b = &mut self.pipes[dir][main];
        let wait = (b.free - t).max(0.0);
        if lost || wait > w.buffer {
            return;
        }
        b.free = t + wait + (body.len() + 52) as f64 / w.rate;
        let at = b.free + w.delay;
        self.pipes[dir][path as usize].q.push_back((at, class, pn, body.to_vec()));
    }
}
struct Port<'a>(&'a RefCell<Net>, usize);
impl Outlet for Port<'_> {
    fn send(&mut self, path: u16, class: u8, pn: u64, body: &[u8]) {
        self.0.borrow_mut().send(self.1, path, class, pn, body);
    }
}
#[derive(Default)]
struct App {
    got: Vec<(f64, u64)>,
    bytes: u64,
    t: f64,
    controls: usize,
}
impl Sink for App {
    fn deliver(&mut self, f: &[u8], _: Option<u16>) {
        let id = u64::from_be_bytes(f[28..36].try_into().unwrap());
        assert_eq!(f, &packet(id, f.len())[..], "内容损坏");
        self.got.push((self.t, id));
        self.bytes += f.len() as u64;
    }
    fn control(&mut self, _: u16, m: &[u8]) {
        assert_eq!(m[..3], [0x55, 1, 2]);
        self.controls += 1;
    }
}
/// 一个 UDP 包，内容由编号决定。
fn packet(id: u64, len: usize) -> Vec<u8> {
    let mut p = vec![0u8; len];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(len as u16).to_be_bytes());
    p[9] = 17;
    p[12..20].copy_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2]);
    p[20..24].copy_from_slice(&(((id % 3) as u32) << 16 | 80).to_be_bytes());
    p[28..36].copy_from_slice(&id.to_be_bytes());
    let mut r = Rng(id);
    p[36..].fill_with(|| r.next() as u8);
    p
}

struct Sim {
    net: RefCell<Net>,
    link: [Link; 2],
    app: [App; 2],
    wake: [f64; 2],
    seq: u64,
    sent: Vec<f64>,
}
impl Sim {
    fn new(wires: Vec<Wire>, tuning: Tuning, seed: u64) -> Sim {
        let tuning = Rc::new(tuning);
        let t = 1000.0;
        let mut link = [Link::new(t, tuning.clone(), seed), Link::new(t, tuning, seed + 1)];
        for l in &mut link {
            for w in &wires {
                l.add_path(
                    t,
                    PathConf { group: w.group, penalty: 0.0, relay: false, reliable: false, mtu: 1420, overhead: 52, rtt: 2.0 * w.delay, proven: true },
                );
            }
        }
        let pipes = || wires.iter().map(|_| Pipe::default()).collect();
        let net = RefCell::new(Net { pipes: [pipes(), pipes()], wires, rng: Rng(seed + 9), t, beats: Default::default() });
        Sim { net, link, app: Default::default(), wake: [t; 2], seq: 0, sent: vec![] }
    }
    fn now(&self) -> f64 {
        self.net.borrow().t - 1000.0
    }
    fn push(&mut self, len: usize) {
        let p = packet(self.seq, len);
        let slot = self.link[0].slot(&p);
        let t = self.net.borrow().t;
        self.link[0].push(t, slot, Buf::symbol(&p));
        self.seq += 1;
        self.sent.push(t);
        self.wake[0] = t;
    }
    fn step(&mut self) {
        self.net.borrow_mut().t += DT;
        let t = self.net.borrow().t;
        for i in 0..2 {
            self.app[i].t = t;
            let paths = self.net.borrow().wires.len();
            for path in 0..paths {
                loop {
                    let mut net = self.net.borrow_mut();
                    let q = &mut net.pipes[1 - i][path].q;
                    let Some((_, class, pn, body)) = q.pop_front_if(|x| x.0 <= t) else { break };
                    drop(net);
                    let mut buf = Buf::new();
                    buf.datagram(body.len() + 8)[8..].copy_from_slice(&body);
                    self.link[i].on_packet(t, path as u16, class, pn, &mut buf, body.len(), &mut self.app[i]);
                    self.wake[i] = t;
                }
            }
            if self.wake[i] <= t {
                let env = Env { seen: t, busy: 0.2, clock: || 0.0 };
                self.wake[i] = self.link[i].poll(t, &env, &mut Port(&self.net, i), &mut self.app[i]);
                assert!(self.wake[i] > t, "poll 要求立即再次调用");
            }
        }
    }
    /// 一直有数据要发，直到 until；入口最多排 queue 字节。返回这段时间的净荷速率（Mbps）。
    fn bulk(&mut self, until: f64, queue: usize) -> f64 {
        let (t0, b0) = (self.now(), self.app[1].bytes);
        while self.now() < until {
            for _ in 0..200 {
                if self.link[0].queued() < queue {
                    self.push(1420);
                }
            }
            self.step();
        }
        (self.app[1].bytes - b0) as f64 * 8e-6 / (until - t0)
    }
    /// 每 gap 秒发一个 len 字节的包，过 secs 秒。返回其间 FEC 开启的时间。
    fn steady(&mut self, secs: f64, gap: f64, len: usize) -> f64 {
        let (end, mut next, mut on) = (self.now() + secs, self.now(), 0.0);
        while self.now() < end {
            if self.now() >= next {
                self.push(len);
                next += gap;
            }
            self.step();
            on += DT * self.link[0].stats().fec as u8 as f64;
        }
        on
    }
    fn idle(&mut self, secs: f64) {
        let end = self.now() + secs;
        while self.now() < end {
            self.step();
        }
    }
    /// 没有到达对端的包数，不含入口丢弃的。
    fn lost(&self) -> u64 {
        let mut ids: Vec<u64> = self.app[1].got.iter().map(|x| x.1).collect();
        ids.sort_unstable();
        let n = ids.len();
        ids.dedup();
        assert_eq!(n, ids.len(), "重复交付");
        self.seq - self.link[0].stats().dropped - n as u64
    }
}

#[test]
fn clean_path_fills_link_without_loss() {
    for rtt in [0.01, 0.05, 0.2] {
        let mut s = Sim::new(vec![Wire::new(100.0, rtt, 0.0)], Tuning::default(), 1);
        s.bulk(2.0 + 10.0 * rtt, 300_000);
        let rate = s.bulk(8.0 + 10.0 * rtt, 300_000);
        s.idle(1.0);
        let st = s.link[0].stats();
        println!("rtt={rtt} 速率={rate:.1} 丢失={} {st:?}", s.lost());
        assert!(rate > 85.0, "{rate}");
        assert_eq!(s.lost(), 0);
        assert!(!st.fec);
    }
}

#[test]
fn random_and_burst_loss_are_repaired() {
    // 成串丢包时，速率随种子在 22 到 37 Mbps 之间，平均 32，所以看多个种子的平均。
    for (loss, burst, part) in [(0.02, 1.0, 0.7), (0.10, 1.0, 0.7), (0.05, 5.0, 0.6)] {
        let list = seeds(0..12, |seed| {
            let mut s = Sim::new(vec![Wire { burst, ..Wire::new(50.0, 0.05, loss) }], Tuning::default(), seed);
            s.bulk(4.0, 200_000);
            let rate = s.bulk(14.0, 200_000);
            s.idle(1.0);
            let (st, rx) = (s.link[0].stats(), s.link[1].stats());
            assert!(st.fec);
            assert_eq!(s.lost(), 0);
            assert!(rx.fixed > 2 * rx.refetched, "{rx:?}");
            (rate, rx.fixed, rx.refetched)
        });
        let rate = list.iter().map(|x| x.0).sum::<f64>() / list.len() as f64;
        let (fixed, again) = list.iter().fold((0, 0), |a, x| (a.0 + x.1, a.1 + x.2));
        println!("loss={loss} burst={burst} 平均 {rate:.1}，解回 {fixed}，重传 {again}，{list:?}");
        assert!(rate > 50.0 * (1.0 - loss) * part, "{rate}");
        assert!(fixed > 5 * again, "{fixed} {again}");
    }
}

#[test]
fn slow_flows_use_more_paths() {
    // 中间链路对每条流限速 5 Mbps：单条只有 5，自适应应当接近 24 条的总和。
    let wires: Vec<Wire> = (0..24).map(|_| Wire::new(5.0, 0.05, 0.005)).collect();
    let mut one = Sim::new(wires.clone(), Tuning { max_paths: 1, ..Default::default() }, 3);
    let single = one.bulk(8.0, 200_000);
    let mut s = Sim::new(wires, Tuning::default(), 3);
    s.bulk(8.0, 1_000_000);
    let rate = s.bulk(14.0, 1_000_000);
    s.idle(1.5);
    println!("单条 {single:.1}，自适应 {rate:.1}，启用 {}，丢失 {}", s.link[0].stats().active, s.lost());
    assert!(single < 5.0 && rate > 80.0, "{single} {rate}");
    assert_eq!(s.lost(), 0);
}

#[test]
fn shared_bottleneck_does_not_keep_many_paths() {
    let wires: Vec<Wire> = (0..32).map(|_| Wire { shared: true, ..Wire::new(50.0, 0.04, 0.0) }).collect();
    let mut s = Sim::new(wires, Tuning::default(), 4);
    s.bulk(10.0, 400_000);
    let rate = s.bulk(16.0, 400_000);
    let st = s.link[0].stats();
    println!("速率 {rate:.1}，启用 {}，丢失率 {:.4}", st.active, st.lost as f64 / st.sent as f64);
    assert!(rate > 42.0 && st.active <= 8);
}

#[test]
fn growing_flow_does_not_flood_shared_bottleneck() {
    // 内层每往返翻一倍，全部承载共用一条总带宽：还没见过加条数有用，不能照着翻倍的势头开出几十条，把线路冲满。
    for (active, loss) in seeds(1..5, |seed| {
        let wires = (0..64).map(|_| Wire { shared: true, ..Wire::new(100.0, 0.05, 0.0) }).collect();
        let mut s = Sim::new(wires, Tuning::default(), seed);
        let mut most = 0;
        while s.now() < 3.0 {
            let got = s.app[1].got.len();
            while s.seq < (2 * got as u64 + 10).min(got as u64 + 1200) {
                s.push(1420);
            }
            s.step();
            most = most.max(s.link[0].stats().active);
        }
        let st = s.link[0].stats();
        s.idle(1.0);
        assert_eq!(s.lost(), 0);
        (most, st.lost as f64 / st.sent as f64)
    }) {
        println!("最多启用 {active}，丢失率 {loss:.4}");
        assert!(active <= 8 && loss < 0.1, "{active} {loss}");
    }
}

#[test]
fn failover_keeps_every_packet() {
    // 第一组 3 秒时彻底中断，切到较慢的第二组；3 秒后恢复，再切回来。
    let wires = vec![Wire { down: (1003.0, 1006.0), ..Wire::new(50.0, 0.03, 0.0) }, Wire { group: 1, ..Wire::new(40.0, 0.09, 0.0) }];
    let mut s = Sim::new(wires, Tuning::default(), 5);
    while s.now() < 14.0 {
        if s.link[0].queued() < 20_000 {
            s.push(1000);
        }
        s.step();
    }
    s.idle(1.0);
    let at = |t: f64| s.app[1].got.iter().filter(|x| x.0 >= 1000.0 + t && x.0 < 1001.0 + t).count();
    let gap = s.app[1].got.windows(2).filter(|w| w[1].0 < 1014.0).map(|w| w[1].0 - w[0].0).fold(0.0, f64::max);
    println!(
        "每秒包数 {:?}，最长停顿 {:.0} ms，丢失 {}，{:?}",
        (0..14).map(|i| at(i as f64)).collect::<Vec<_>>(),
        gap * 1e3,
        s.lost(),
        s.link[0].stats().failovers
    );
    assert_eq!(s.lost(), 0);
    assert!(gap < 0.4, "{gap}");
    assert!(s.link[0].path_stats(0).unwrap().active && !s.link[0].path_stats(0).unwrap().dead);
}

#[test]
fn total_outage_recovers() {
    let mut s = Sim::new(vec![Wire { down: (1003.0, 1008.0), ..Wire::new(20.0, 0.04, 0.0) }], Tuning::default(), 6);
    let mut most = 0;
    while s.now() < 12.0 {
        if s.link[0].queued() < 20_000 {
            s.push(1200);
        }
        s.step();
        if s.now() > 5.5 && s.now() < 8.0 {
            most = most.max(s.net.borrow().pipes[0][0].q.len());
        }
    }
    let first = s.app[1].got.iter().find(|x| x.0 > 1007.9).unwrap().0 - 1008.0;
    println!("恢复用时 {:.0} ms，中断期间在途 {most}", first * 1e3);
    assert!(first < 0.8, "{first}");
}

#[test]
fn idle_link_is_silent_and_small() {
    let mut s = Sim::new(vec![Wire::new(50.0, 0.04, 0.01)], Tuning::default(), 7);
    s.bulk(4.0, 100_000);
    s.idle(80.0);
    assert_eq!(s.lost(), 0);
    assert!(s.wake.iter().all(|w| w.is_infinite()), "{:?}", s.wake);
    let before = s.link[0].stats().wire_tx + s.link[1].stats().wire_tx;
    s.idle(30.0);
    assert_eq!(before, s.link[0].stats().wire_tx + s.link[1].stats().wire_tx);
    // 空闲之后立即可用。
    let n = s.app[1].got.len();
    for _ in 0..20 {
        s.push(400);
    }
    s.link[1].control(None, &[0x55, 1, 2, 3]);
    s.wake[1] = 0.0;
    s.idle(0.5);
    assert_eq!(s.app[1].got.len(), n + 20);
    assert_eq!(s.app[0].controls, 1);
}

#[test]
fn lost_tail_is_resent() {
    // 发完最后一批，线路就断一阵：最后几个包和随后的策略包都丢了，恢复后仍要补上。
    for (rtt, off) in [(0.05, 0.1), (0.05, 0.25), (0.3, 0.4), (0.3, 1.0)] {
        let mut s = Sim::new(vec![Wire { down: (1002.0, 1002.0 + off), ..Wire::new(50.0, rtt, 0.0) }], Tuning::default(), 21);
        while s.now() < 2.005 {
            if s.link[0].queued() < 20_000 {
                s.push(1000);
            }
            s.step();
        }
        s.idle(off + 6.0 * rtt + 0.2);
        println!("往返 {rtt} 断 {off}：缺 {}，重传 {}", s.lost(), s.link[1].stats().refetched);
        assert_eq!(s.lost(), 0);
    }
}

#[test]
fn sparse_traffic_has_no_extra_delay() {
    // 每 20 毫秒一个小包，丢 5%：绝大多数应当在一个单程内到达，丢的也要很快补上。
    let mut s = Sim::new(vec![Wire::new(100.0, 0.06, 0.05)], Tuning::default(), 8);
    let mut next = 0.0;
    while s.now() < 60.0 {
        if s.now() >= next {
            s.push(120);
            next += 0.02;
        }
        s.step();
    }
    s.idle(1.0);
    let mut d: Vec<f64> = s.app[1].got.iter().map(|x| x.0 - s.sent[x.1 as usize]).collect();
    d.sort_by(f64::total_cmp);
    let q = |p: f64| d[(p * (d.len() - 1) as f64) as usize] * 1e3;
    println!("时延 50% {:.1} 95% {:.1} 99% {:.1} 最大 {:.1} ms，丢失 {}", q(0.5), q(0.95), q(0.99), q(1.0), s.lost());
    assert!(q(0.5) < 32.0 && q(0.99) < 160.0);
    assert_eq!(s.lost(), 0);
}

#[test]
fn control_packets_keep_no_beat() {
    let mut s = Sim::new(vec![Wire::new(20.0, 0.1, 0.0)], Tuning::default(), 11);
    s.bulk(20.0, 100_000);
    // 平均间隔不变，但不能集中在一处。策略包每四分之一个往返一个，反馈每 5 毫秒一个。
    for (name, times, mean) in [("策略", 0, None), ("反馈", 1, Some(0.0055))] {
        let net = s.net.borrow();
        let mut gaps: Vec<f64> = net.beats[times].windows(2).filter(|w| w[0] > 1005.0).map(|w| w[1] - w[0]).collect();
        gaps.sort_by(f64::total_cmp);
        let q = |p: f64| gaps[(p * (gaps.len() - 1) as f64) as usize];
        let avg = gaps.iter().sum::<f64>() / gaps.len() as f64;
        let peak = gaps.iter().map(|x| gaps.iter().filter(|y| (*y - x).abs() < 0.04 * avg).count()).max().unwrap();
        println!("{name}：{} 个，平均 {:.2} ms，一成 {:.2}，九成 {:.2}，最集中处 {peak}", gaps.len(), avg * 1e3, q(0.1) * 1e3, q(0.9) * 1e3);
        assert!(q(0.9) > 1.3 * q(0.1) && peak < gaps.len() / 3);
        assert!(mean.is_none_or(|m| (avg - m).abs() < 0.0004), "{avg}");
    }
}

/// 每个种子各用一个线程，返回各自的结果。
fn seeds<T: Send>(list: std::ops::Range<u64>, run: impl Fn(u64) -> T + Sync) -> Vec<T> {
    std::thread::scope(|x| {
        list.map(|seed| {
            x.spawn({
                let run = &run;
                move || run(seed)
            })
        })
        .collect::<Vec<_>>()
        .into_iter()
        .map(|h| h.join().unwrap())
        .collect()
    })
}

#[test]
fn limits_leave_room_for_fast_long_paths() {
    // 1 Gbps、往返 300 毫秒：分在 256 条承载上，丢 10%；或者只有一条，成串地丢 20%，窗口和交织都到最大。
    // 加速途中丢得最多，方程也积得最多。接收端的各项上限不应当妨碍补包。手机上表小，按承载数同比减少。
    let n = Tuning::default().max_paths;
    let full = 4.0 * n as f64;
    let many = (0..n).map(|_| Wire::new(4.0, 0.3, 0.1)).collect::<Vec<_>>();
    let one = vec![Wire { burst: 20.0, ..Wire::new(full, 0.3, 0.2) }];
    // 单条、成串地丢，加速快慢全看开头有没有碰上长串，所以看四个种子里较快的三个。
    for (wires, least, list) in [(many, 0.3 * full, 12..13), (one, 0.4 * full, 1..5)] {
        let need = list.end - list.start - (list.end - list.start) / 4;
        let ok = seeds(list, |seed| {
            let mut s = Sim::new(wires.clone(), Tuning::default(), seed);
            let mut rate = 0.0;
            while rate < least && s.now() < 25.0 {
                let end = s.now() + 1.0;
                rate = s.bulk(end, 8_000_000);
            }
            let (tx, rx) = (s.link[0].stats(), s.link[1].stats());
            println!("{:.0} 秒时 {rate:.0} Mbps，启用 {}，w={} 交织 {}，收 {rx:?}", s.now(), tx.active, tx.window, tx.stride);
            assert!(rx.gone == 0 && rx.over < rx.repairs / 5, "{rx:?}");
            s.idle(3.0);
            assert_eq!(s.lost(), 0);
            // 只有一条时，要靠修复包补上，而不是靠重传。
            rate >= least && tx.window * tx.stride >= 512 && (tx.active > 1 || rx.fixed > 2 * rx.refetched)
        });
        assert!(ok.iter().filter(|x| **x).count() as u64 >= need, "{ok:?}");
    }
}

#[test]
fn garbage_after_decryption_never_panics() {
    // 内容来自已认证的对端，但仍不能让它把进程弄垮。
    let mut s = Sim::new(vec![Wire::new(50.0, 0.04, 0.0)], Tuning::default(), 10);
    s.bulk(0.5, 50_000);
    let mut rng = Rng(77);
    struct Null;
    impl Sink for Null {
        fn deliver(&mut self, _: &[u8], _: Option<u16>) {}
        fn control(&mut self, _: u16, _: &[u8]) {}
    }
    for i in 0..200_000u64 {
        let n = rng.below(80) as usize + 1;
        let mut buf = Buf::new();
        for x in buf.datagram(n + 8)[8..].iter_mut() {
            *x = rng.next() as u8;
        }
        if i % 4 != 0 {
            buf.datagram(n + 8)[8] = [0x50, 0x51, 0x52, 0x30, 0x3f, 0xA0, 0x5E][rng.below(7) as usize];
        }
        let class = (i % 8 != 0) as u8;
        let pn = 1000 + i + rng.below(50);
        let t = s.net.borrow().t;
        s.link[1].on_packet(t, 0, class, pn, &mut buf, n, &mut Null);
        if i % 64 == 0 {
            s.net.borrow_mut().t += DT;
            let env = Env { seen: t, busy: 0.2, clock: || 0.0 };
            s.link[1].poll(t, &env, &mut Port(&s.net, 1), &mut Null);
        }
    }
}

#[test]
fn heavy_loss_does_not_stop_growth() {
    // 丢包两成是线路本来就有的，不能因此以为条数太多而不敢加。每条流限速越低，越要靠条数。
    for flow in [10.0, 20.0] {
        for (rate, active) in seeds(1..5, |seed| {
            let mut s = Sim::new((0..64).map(|_| Wire::new(flow, 0.05, 0.2)).collect(), Tuning::default(), seed);
            s.bulk(1.5, 2_000_000);
            let rate = s.bulk(4.0, 2_000_000);
            let active = s.link[0].stats().active;
            s.idle(2.0);
            assert_eq!(s.lost(), 0);
            (rate, active)
        }) {
            println!("每条 {flow}：速率 {rate:.0}，启用 {active}");
            assert!(rate > 0.5 * 64.0 * flow && active >= 48, "{rate} {active}");
        }
    }
}

#[test]
fn losing_one_of_two_paths_leaves_no_long_gap() {
    // 两条同时满载，断开一条两秒。正向另有每 5 毫秒一个小包，反向每秒 5,000 个小包。
    for (rtt, burst, loss) in [(0.05, 1.0, 0.01), (0.05, 5.0, 0.05), (0.2, 1.0, 0.01)] {
        let w = Wire { burst, ..Wire::new(200.0, rtt, loss) };
        let mut s = Sim::new(vec![w, Wire { down: (1003.0, 1005.0), ..w }], Tuning::default(), 11);
        let (mut probes, mut bytes) = (std::collections::HashSet::new(), vec![]);
        for i in 1..=14000u64 {
            while s.link[0].queued() < 1_000_000 {
                s.push(1420);
            }
            if i % 10 == 0 {
                probes.insert(s.seq);
                s.push(100);
            }
            if i % 2 == 0 {
                let p = packet(i, 80);
                let (t, slot) = (s.net.borrow().t, s.link[1].slot(&p));
                s.link[1].push(t, slot, Buf::symbol(&p));
                s.wake[1] = t;
            }
            s.step();
            if i % 2000 == 0 {
                bytes.push(s.app[1].bytes);
            }
        }
        let gap = |x: &mut dyn Iterator<Item = f64>| {
            let list: Vec<f64> = x.filter(|&t| t > 1002.0).collect();
            list.windows(2).map(|w| w[1] - w[0]).fold(0.0, f64::max)
        };
        let ahead = gap(&mut s.app[1].got.iter().filter(|x| probes.contains(&x.1)).map(|x| x.0));
        let back = gap(&mut s.app[0].got.iter().map(|x| x.0));
        let rate = |a: usize, b: usize| (bytes[b] - bytes[a]) as f64 * 8e-6 / (b - a) as f64;
        println!("断时 {:.0} Mbps，恢复后 {:.0} Mbps，最长停顿 {:.0}、{:.0} ms", rate(2, 4), rate(5, 6), ahead * 1e3, back * 1e3);
        assert!(ahead < 0.2 + rtt && back < 0.05, "{ahead} {back}");
        // 往返越长，断开时在途、需要重发的越多。
        assert!(rate(2, 4) > if rtt > 0.1 { 90.0 } else { 120.0 } && rate(5, 6) > 200.0);
        s.idle(2.0);
        assert_eq!(s.lost(), 0);
    }
}

#[test]
fn unreachable_spares_are_dropped_at_once() {
    // 四条承载共用 200 Mbps，其中两条闲置之后已经不通，但还没有人知道。先有一段 40 Mbps 的流量，停一阵，再满速发。
    for (rate, tx) in seeds(1..5, |seed| {
        let w = Wire { shared: true, ..Wire::new(200.0, 0.04, 0.02) };
        let broken = Wire { down: (0.0, f64::MAX), ..w };
        let mut s = Sim::new(vec![w, broken, broken, w], Tuning::default(), seed);
        while s.now() < 4.0 {
            while (s.seq as f64) < s.now() * 5e6 / 1278.0 {
                s.push(1278);
            }
            s.step();
        }
        s.idle(12.0);
        let first = s.link[0].stats();
        let end = s.now() + 3.0;
        let rate = s.bulk(end, 1_000_000);
        let mut st = s.link[0].stats();
        (st.sent_source, st.sent_rtx) = (st.sent_source - first.sent_source, st.sent_rtx - first.sent_rtx);
        s.idle(2.0);
        assert_eq!(s.lost(), 0);
        (rate, st)
    }) {
        println!("速率 {rate:.0}，源包 {}，重传 {}，启用 {}", tx.sent_source, tx.sent_rtx, tx.active);
        assert!(rate > 120.0 && tx.sent_rtx < tx.sent_source / 3, "{rate}");
    }
}

#[test]
fn receiver_asks_again_when_nothing_arrives() {
    // 停发前后两个方向都中断一秒：对端的请求丢了，此后又没有包来提醒它。中断从不同的时刻开始，都不能少一个包。
    let left = seeds(0..24, |k| {
        let from = 1001.0 + 0.005 * k as f64;
        let mut s = Sim::new(vec![Wire { down: (from, from + 1.0), ..Wire::new(50.0, 0.04, 0.1) }], Tuning::default(), k);
        s.bulk(1.0, 50_000);
        s.idle(6.0);
        s.lost()
    });
    println!("{left:?}");
    assert!(left.iter().all(|x| *x == 0), "{left:?}");
}

/// 线路短暂丢了一批包，此后没有丢包：流量再小，纠错也应当在十几秒内关闭。
#[test]
fn fec_stops_soon_after_loss_ends() {
    for (gap, most) in [(0.0024, 25.0), (0.0006, 8.0)] {
        let list = seeds(0..4, |seed| {
            let mut s = Sim::new(vec![Wire::new(1000.0, 0.05, 0.0)], Tuning::default(), seed);
            s.steady(2.0, gap, 1400);
            s.net.borrow_mut().wires[0].loss = 0.6;
            s.steady(0.5, gap, 1400);
            s.net.borrow_mut().wires[0].loss = 0.0;
            let on = s.steady(40.0, gap, 1400);
            s.idle(1.0);
            assert_eq!(s.lost(), 0);
            on
        });
        println!("每 {gap} 秒一个包：恢复后又开了 {list:?} 秒");
        assert!(list.iter().all(|&x| x > 1.0 && x < most), "{list:?}");
    }
}

/// 大包因为路径 MTU 变小而走不过去：改用小包之后就不丢了，纠错应当立即关闭，不再打开。
#[test]
fn oversize_loss_does_not_keep_fec_on() {
    for seed in 0..4 {
        let mut s = Sim::new(vec![Wire { limit: 1300, ..Wire::new(1000.0, 0.05, 0.0) }], Tuning::default(), seed);
        assert!(s.steady(0.5, 0.0006, 1400) > 0.1);
        s.link[0].set_path_mtu(0, 1280);
        assert!(s.steady(10.0, 0.0006, 1200) < 0.05);
    }
}
