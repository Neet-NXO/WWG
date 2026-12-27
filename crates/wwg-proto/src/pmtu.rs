//! 路径 MTU 探测，每条 UDP 或原始 IP 路径一个；TCP、TLS 路径不用它。
//!
//! 大小一律指外层 IP 包长。路径建立后立即按 1,500 使用，同时探测：每一轮发三个该大小的包和一个
//! 不超过 1,280 的小包，三个都丢而小包正常，才算过不去，因此普通丢包很少引起误判，路径整个中断时也不会调整。
//! 探测包是带填充的 PING（标志位 0），必须禁止分片（DF）发出。小包的大小、它在四个包里的位置、
//! 间隔和二分的位置都是随机的，免得每条路径开头都是同一串长度。
use wwg_base::{rand_range, random_below};

/// 最小值。更窄的路径不支持。
pub const MIN: usize = 1280;
pub const MAX: usize = 1500;
/// 常见的真实值：以太网、PPPoE、各种隧道。先试它们，再二分。
const COMMON: [usize; 6] = [MAX, 1492, 1480, 1452, 1420, 1400];
/// 精度。
const STEP: usize = 8;
/// 一轮发几个包，其中一个是小包。
const ROUND: usize = 4;
/// 上层没有报告结果时，最多等这么久就算丢失。
const PATIENCE: f64 = 5.0;

/// 数据报里除内层帧以外的字节数。head：IP 头加 UDP 头，即 28（IPv4）、48（IPv6），原始 IP 承载为 20、40。
/// 测 MTU 时 PING 的附带长度 = 探测大小 − overhead − `wire::PING_LEN`。
pub fn overhead(head: usize, relay: bool) -> usize {
    head + 24 + if relay { 8 } else { 0 }
}
/// 内层帧的上限：给修复包留 8 字节，不超过网卡的 1,420。
pub fn inner(pmtu: usize, overhead: usize) -> usize {
    pmtu.saturating_sub(overhead + 8).min(1420)
}

pub struct Pmtu {
    /// 正在使用的值。
    cur: usize,
    /// 确认能通过的最大值。
    lo: usize,
    /// 确认不能通过的最小值。
    hi: usize,
    /// 正在探测的大小，0 表示没有。
    size: usize,
    sent: usize,
    lost: usize,
    /// 小包是这一轮的第几个。
    turn: usize,
    /// 本轮的小包有回音。
    small: bool,
    passed: bool,
    /// 下一次动作的时刻；None 表示探测刚结束，还没有安排下次。
    next: Option<f64>,
    /// 连续几轮没有结论。
    dull: i32,
}

impl Pmtu {
    pub fn new(now: f64) -> Pmtu {
        let mut p = Pmtu { cur: MAX, lo: MIN, hi: MAX + 1, size: 0, sent: 0, lost: 0, turn: 0, small: false, passed: false, next: None, dull: 0 };
        p.verify(now);
        p
    }
    /// 现在应当使用的外层上限。
    pub fn mtu(&self) -> usize {
        self.cur
    }
    /// 正在探测，还没有定论。
    pub fn probing(&self) -> bool {
        self.size != 0
    }

    /// 立即重新确认。路径可能变了，或发现黑洞（大包接连丢失而小包正常）时调用；正在探测时不起作用。
    pub fn verify(&mut self, now: f64) {
        if self.size == 0 {
            (self.lo, self.hi, self.dull) = (MIN, MAX + 1, 0);
            self.begin(if self.cur > MIN { self.cur } else { MAX }, now);
        }
    }

    fn begin(&mut self, size: usize, at: f64) {
        (self.size, self.next) = (size, Some(at));
        (self.sent, self.lost, self.small, self.passed) = (0, 0, false, false);
        self.turn = random_below(ROUND as u64) as usize;
    }
    /// 接着试哪个大小：先试范围内的常见值，再二分。没有可试的返回 0。
    fn pick(&self) -> usize {
        if self.lo >= MAX || self.hi - self.lo <= STEP {
            return 0;
        }
        let (lo, hi) = (self.lo, self.hi);
        let middle = || (lo + (hi - lo) * (random_below(41) as usize + 30) / 100).max(lo + 1);
        COMMON.into_iter().find(|c| (lo + 1..hi).contains(c)).unwrap_or_else(middle)
    }
    fn fail(&mut self, size: usize) {
        self.hi = self.hi.min(size.max(MIN + 1));
        if self.lo >= self.hi {
            self.lo = MIN;
        }
        if self.cur >= self.hi {
            self.cur = self.lo;
        }
    }

    /// 探测包有回音。小包的任何回音（例如平常的 PONG）也可以报告，能让判断更快。
    pub fn on_ack(&mut self, size: usize) {
        self.small |= size <= MIN;
        self.passed |= self.size != 0 && size >= self.size;
    }
    /// 探测包没有回音。何时算丢失由上层按 RTT 决定，建议不短于 1.5 倍 RTT 加 50 毫秒。
    pub fn on_lost(&mut self, size: usize) {
        self.lost += (size == self.size) as usize;
    }
    /// 系统拒绝发送这么大的包（EMSGSIZE）：本机网卡或已知的路径 MTU 更小。
    pub fn on_emsgsize(&mut self, size: usize) {
        self.fail(size);
        if self.size == 0 || self.size >= self.hi {
            let next = self.pick();
            self.begin(next, 0.0);
            if next == 0 {
                self.next = None;
            }
        }
    }

    /// 该发多大的探测包。反复调用直到返回 None；每次 `on_*` 之后也要调用。
    pub fn poll(&mut self, now: f64) -> Option<usize> {
        if self.size != 0 {
            let late = self.sent == ROUND && self.next.is_some_and(|t| now >= t);
            if self.passed {
                (self.lo, self.cur, self.dull) = (self.size, self.size, 0);
                self.advance(now);
            } else if self.lost >= 3 || late {
                if self.small {
                    self.dull = 0;
                    self.fail(self.size);
                    self.advance(now);
                } else {
                    // 小包也不通：路径中断或丢包严重，不下结论，越等越久。
                    self.dull = (self.dull + 1).min(9);
                    self.begin(self.size, now + 0.1 * 2f64.powi(self.dull) * rand_range(0.8, 1.2));
                }
            }
        }
        let next = *self.next.get_or_insert_with(|| now + rand_range(600.0, 1200.0));
        if now < next {
            return None;
        }
        if self.size == 0 {
            self.verify(now);
        }
        if self.sent == ROUND {
            return None;
        }
        let size = if self.sent == self.turn { MIN - random_below(120) as usize } else { self.size };
        self.sent += 1;
        // 几个包错开一点，免得同时落进一次突发丢包。
        self.next = Some(now + if self.sent == ROUND { PATIENCE } else { rand_range(0.005, 0.04) });
        Some(size)
    }
    fn advance(&mut self, now: f64) {
        let size = self.pick();
        self.begin(size, now);
        if size == 0 {
            self.next = None;
        }
    }

    /// 下一次需要 `poll` 的时刻。
    pub fn wake(&self) -> f64 {
        self.next.unwrap_or(0.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wwg_base::Rng;

    /// 一条真实上限为 mtu 的路径：返回收敛用时、发出的大包数。
    fn run(p: &mut Pmtu, now: &mut f64, mtu: impl Fn(f64) -> usize, loss: f64, rng: &mut Rng, until: impl Fn(&Pmtu, f64) -> bool) -> (f64, usize) {
        let rtt = 0.1;
        let (start, mut big) = (*now, 0);
        let mut flight: Vec<(f64, usize, bool)> = vec![];
        loop {
            assert!(*now - start < 4000.0);
            while let Some(size) = p.poll(*now) {
                assert!((MIN - 120..=MAX).contains(&size));
                big += (size > MIN) as usize;
                let ok = size <= mtu(*now) && rng.unit() >= loss;
                flight.push((*now + if ok { rtt } else { 2.0 * rtt }, size, ok));
                assert!(flight.len() < 50);
            }
            assert!(p.wake() > *now);
            if until(p, *now) {
                return (*now - start, big);
            }
            *now = flight.iter().map(|f| f.0).fold(p.wake(), f64::min);
            flight.retain(|f| {
                if f.0 <= *now {
                    if f.2 { p.on_ack(f.1) } else { p.on_lost(f.1) }
                }
                f.0 > *now
            });
        }
    }

    #[test]
    fn converges_for_every_mtu() {
        for (loss, slack) in [(0.0, 1.0), (0.1, 4.0)] {
            let (mut worst, mut good) = (0.0f64, 0);
            for mtu in MIN..=MAX {
                let (mut rng, mut now) = (Rng(mtu as u64), 5.0);
                let mut p = Pmtu::new(now);
                assert_eq!(p.mtu(), MAX);
                let (t, big) = run(&mut p, &mut now, |_| mtu, loss, &mut rng, |p, _| !p.probing());
                worst = worst.max(t);
                assert!(p.mtu() <= mtu && big < 150);
                good += (p.mtu() + STEP >= mtu && (!COMMON.contains(&mtu) || p.mtu() == mtu)) as usize;
                // 之后十到二十分钟内完全安静
                assert!((600.0..1200.0).contains(&(p.wake() - now)));
            }
            println!("丢包 {loss}：最慢 {worst:.2} 秒收敛，{good} / 221 个达到 8 字节精度");
            assert!(worst < 3.5 * slack);
            assert!(good as f64 >= 221.0 * if loss == 0.0 { 1.0 } else { 0.95 });
        }
    }

    /// 过不去时一个超时之内就要回落，不能一边探测一边继续丢包。
    #[test]
    fn falls_back_at_once() {
        let (mut rng, mut now) = (Rng(1), 0.0);
        let mut p = Pmtu::new(now);
        let (t, _) = run(&mut p, &mut now, |_| 1400, 0.0, &mut rng, |p, _| p.mtu() < MAX);
        assert_eq!(p.mtu(), MIN);
        assert!(t < 0.33, "{t}"); // 四个包错开发出，间隔随机，最多合计 0.12 秒，再加上 0.2 秒的超时
    }

    #[test]
    fn full_size_path_needs_one_round_trip() {
        let (mut rng, mut now) = (Rng(1), 0.0);
        let mut p = Pmtu::new(now);
        let (t, big) = run(&mut p, &mut now, |_| 1500, 0.0, &mut rng, |p, _| !p.probing());
        assert!(t < 0.15 && big <= 3 && p.mtu() == MAX);
    }

    /// 路径变窄，经 verify 或定时重测发现；变宽后在下次重测时恢复。
    #[test]
    fn follows_changes() {
        let (mut rng, mut now) = (Rng(2), 0.0);
        let mut p = Pmtu::new(now);
        let settled = |p: &Pmtu, _: f64| !p.probing();
        run(&mut p, &mut now, |_| 1492, 0.02, &mut rng, settled);
        assert_eq!(p.mtu(), 1492);
        p.verify(now);
        let (t, _) = run(&mut p, &mut now, |_| 1412, 0.02, &mut rng, settled);
        assert!((1404..=1412).contains(&p.mtu()) && t < 4.0);
        // 定时重测
        let then = p.wake();
        run(&mut p, &mut now, |_| 1500, 0.02, &mut rng, |p, now| now > then && !p.probing());
        assert_eq!(p.mtu(), 1500);
        let then = p.wake();
        run(&mut p, &mut now, |_| 1300, 0.02, &mut rng, |p, now| now > then && !p.probing());
        assert!((1292..=1300).contains(&p.mtu()));
        // 从最小值也能回升
        let mut p = Pmtu::new(now);
        run(&mut p, &mut now, |_| 1280, 0.0, &mut rng, settled);
        assert_eq!(p.mtu(), MIN);
        p.verify(now);
        run(&mut p, &mut now, |_| 1452, 0.0, &mut rng, settled);
        assert_eq!(p.mtu(), 1452);
    }

    /// 路径整个不通时不下结论，探测越来越疏；恢复后照常完成。
    #[test]
    fn dead_path_changes_nothing() {
        let (mut rng, mut now) = (Rng(3), 0.0);
        let mut p = Pmtu::new(now);
        let (_, big) = run(&mut p, &mut now, |_| 0, 0.0, &mut rng, |_, now| now > 600.0);
        assert!(p.mtu() == MAX && big < 80, "{big}");
        run(&mut p, &mut now, |_| 1480, 0.0, &mut rng, |p, _| !p.probing());
        assert_eq!(p.mtu(), 1480);
    }

    #[test]
    fn emsgsize() {
        let mut p = Pmtu::new(0.0);
        // 跳过小包，它的位置是随机的。
        let big = |p: &mut Pmtu, t: f64| p.poll(t).filter(|s| *s > MIN).or_else(|| p.poll(t + 0.05));
        assert_eq!(big(&mut p, 0.0), Some(1500));
        p.on_emsgsize(1500);
        assert_eq!((p.mtu(), big(&mut p, 0.0)), (MIN, Some(1492)));
        p.on_emsgsize(1492);
        assert_eq!(big(&mut p, 0.0), Some(1480));
        p.on_ack(1480);
        let next = big(&mut p, 0.1).unwrap();
        assert!((1481..1492).contains(&next) && p.mtu() == 1480);
        // 迟到的旧结果不算数
        p.on_lost(1500);
        p.on_lost(1500);
        p.on_lost(1500);
        p.on_ack(MIN);
        assert!(p.poll(0.2).is_some() && p.mtu() == 1480);
        // 稳定之后网卡 MTU 变小
        let (mut rng, mut now) = (Rng(4), 0.1);
        run(&mut p, &mut now, |_| 1480, 0.0, &mut rng, |p, _| !p.probing());
        p.on_emsgsize(1480);
        assert_eq!(p.mtu(), MIN);
        run(&mut p, &mut now, |_| 1420, 0.0, &mut rng, |p, _| !p.probing());
        assert_eq!(p.mtu(), 1420);
        // 连最小值都发不出
        for size in [1281, 1280, 1, 0] {
            p.on_emsgsize(size);
            assert_eq!(p.mtu(), MIN);
        }
        assert!(p.poll(now).is_none() && p.wake() > now + 599.0);
    }

    /// 上层没有报告丢失，也能自己走完。
    #[test]
    fn missing_reports() {
        let (mut p, mut now) = (Pmtu::new(0.0), 0.0);
        while p.probing() {
            while let Some(size) = p.poll(now) {
                if size <= 1400 {
                    p.on_ack(size);
                }
            }
            assert!(now < 60.0);
            if p.probing() {
                now = p.wake();
            }
        }
        assert!((1400..1409).contains(&p.mtu()));
    }

    #[test]
    fn random_events() {
        let mut rng = Rng(5);
        for _ in 0..2000 {
            let (mut p, mut now) = (Pmtu::new(0.0), 0.0);
            for _ in 0..200 {
                now += rng.unit() * 0.2;
                let size = match rng.below(3) {
                    0 => rng.below(3000) as usize,
                    1 => COMMON[rng.below(6) as usize],
                    _ => p.size,
                };
                match rng.below(6) {
                    0 => p.on_ack(size),
                    1 | 2 => p.on_lost(size),
                    3 if rng.below(20) == 0 => p.on_emsgsize(size),
                    4 if rng.below(20) == 0 => p.verify(now),
                    _ => {
                        for n in 0.. {
                            assert!(n < 10);
                            let Some(s) = p.poll(now) else { break };
                            assert!((MIN - 120..=MAX).contains(&s));
                        }
                    }
                }
                assert!((MIN..=MAX).contains(&p.mtu()) && p.lo < p.hi);
            }
        }
    }

    /// 往返各丢 10%：一百条路径各过一天，因误判而停在小值的时间可以忽略。
    #[test]
    fn random_loss_is_not_a_black_hole() {
        let (mut rng, mut low) = (Rng(6), 0.0);
        for real in [1500, 1492].repeat(50) {
            let (mut p, mut now) = (Pmtu::new(0.0), 0.0);
            run(&mut p, &mut now, |_| real, 0.19, &mut rng, |p, _| !p.probing());
            while now < 86400.0 {
                let (then, was) = (now, p.mtu() + 16 < real);
                now = p.wake();
                low += if was { now - then } else { 0.0 };
                run(&mut p, &mut now, |_| real, 0.19, &mut rng, |p, _| !p.probing());
            }
        }
        assert!(low < 0.005 * 100.0 * 86400.0, "{low}");
    }

    #[test]
    fn inner_limits() {
        assert_eq!(inner(1500, overhead(28, false)), 1420);
        assert_eq!(inner(1500, overhead(48, false)), 1420);
        assert_eq!(inner(1500, overhead(48, true)), 1412);
        assert_eq!(inner(1280, overhead(48, true)), 1192);
        assert_eq!(inner(10, overhead(48, true)), 0);
    }
}
