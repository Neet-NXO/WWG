//! 一个方向上每个包的去向：限速、排队和丢包。不做 I/O，时间由外部传入。
use std::collections::HashMap;
use wwg_base::Rng;

/// 一个方向的参数。
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Shape {
    /// 总限速和每条流的限速，字节/秒；0 表示不限。
    pub rate: f64,
    pub flow: f64,
    /// 对应的队列长度，字节。
    pub rate_buf: f64,
    pub flow_buf: f64,
    /// 单向时延，秒。
    pub delay: f64,
    pub loss: f64,
    /// 平均连丢几个包；不大于 1 时各包独立。
    pub burst: f64,
    pub cut: bool,
}

/// 一个限速队列，只记录何时空闲。
#[derive(Default)]
struct Shaper {
    free: f64,
}
impl Shaper {
    /// 返回离开队列的时刻；队列已满时返回 None。
    fn pass(&mut self, t: f64, len: f64, rate: f64, buffer: f64) -> Option<f64> {
        if rate <= 0.0 {
            return Some(t);
        }
        let wait = (self.free - t).max(0.0);
        if wait * rate + len > buffer {
            return None;
        }
        self.free = t + wait + len / rate;
        Some(self.free)
    }
    fn stretch(&mut self, t: f64, k: f64) {
        self.free = t + (self.free - t).max(0.0) * k;
    }
}

/// 丢包过程。突发丢包用两状态 Gilbert 模型。
struct Loss {
    rng: Rng,
    bad: bool,
}
impl Loss {
    fn hit(&mut self, s: &Shape) -> bool {
        if s.burst <= 1.0 || s.loss >= 1.0 {
            return self.rng.unit() < s.loss;
        }
        let out = 1.0 / s.burst;
        let enter = out * s.loss / (1.0 - s.loss);
        self.bad = if self.bad { self.rng.unit() >= out } else { self.rng.unit() < enter };
        self.bad
    }
}

type Key = [u8; 37];

/// 五元组。不是 TCP、UDP 的按地址和协议归类；分片没有端口，同样如此；认不出的都算一条流。
fn flow_key(p: &[u8]) -> Key {
    let mut key = [0; 37];
    let (addrs, proto, ports) = match p.first().map(|b| b >> 4) {
        Some(4) if p.len() >= 20 => {
            let whole = u16::from_be_bytes([p[6], p[7]]) & 0x3fff == 0;
            (12..20, p[9], (p[0] as usize & 15) * 4 + if whole { 0 } else { p.len() })
        }
        Some(6) if p.len() >= 40 => (8..40, p[6], 40),
        _ => return key,
    };
    key[..addrs.len()].copy_from_slice(&p[addrs]);
    key[36] = proto;
    if let (6 | 17, Some(x)) = (proto, p.get(ports..ports + 4)) {
        key[32..36].copy_from_slice(x);
    }
    key
}

struct Flow {
    shaper: Shaper,
    loss: Loss,
}
/// 同时记录的流数上限。到了上限就忘掉没有排队的流。
const FLOWS: usize = 1 << 16;

#[derive(Debug, PartialEq)]
pub enum Fate {
    /// 离开队列的时刻，不含传播时延。
    Pass(f64),
    Overflow,
    Lost,
    Cut,
}

/// 一个方向的状态。
pub struct Gate {
    all: Shaper,
    loss: Loss,
    /// 按流限速时，每条流一份。
    flows: Option<HashMap<Key, Flow>>,
    seed: u64,
    /// 出现过的流数。
    pub count: u64,
}
impl Gate {
    pub fn new(per_flow: bool, seed: u64) -> Self {
        let loss = Loss { rng: Rng(seed), bad: false };
        Gate { all: Shaper::default(), loss, flows: per_flow.then(HashMap::new), seed, count: 0 }
    }
    /// 参数在 t 时刻改变。积压的字节数不变，因此还要排多久按新旧速率之比伸缩；返回这个比值，
    /// 已经算过离开时刻的包也要照此调整，否则后来的包会越过它们。两种限速都有时按改动的那种算，只是近似。
    pub fn change(&mut self, t: f64, old: &Shape, new: &Shape) -> f64 {
        let ratio = |a: f64, b: f64| {
            if b <= 0.0 {
                0.0
            } else if a <= 0.0 {
                1.0
            } else {
                a / b
            }
        };
        let (all, flow) = (ratio(old.rate, new.rate), ratio(old.flow, new.flow));
        self.all.stretch(t, all);
        self.flows.iter_mut().flat_map(HashMap::values_mut).for_each(|f| f.shaper.stretch(t, flow));
        if old.flow != new.flow {
            flow
        } else if old.rate != new.rate {
            all
        } else {
            1.0
        }
    }
    /// 断开过：排着队的包都已丢掉。
    pub fn clear(&mut self) {
        self.all.free = 0.0;
        self.flows.iter_mut().flat_map(HashMap::values_mut).for_each(|f| f.shaper.free = 0.0);
    }
    pub fn admit(&mut self, t: f64, pkt: &[u8], s: &Shape) -> Fate {
        if s.cut {
            return Fate::Cut;
        }
        let len = pkt.len() as f64;
        let mut at = t;
        let mut loss = &mut self.loss;
        if let Some(flows) = &mut self.flows {
            let key = flow_key(pkt);
            if flows.len() >= FLOWS && !flows.contains_key(&key) {
                flows.retain(|_, f| f.shaper.free > t);
                if flows.len() >= FLOWS {
                    flows.clear();
                }
            }
            let f = flows.entry(key).or_insert_with(|| {
                let seed = self.seed.wrapping_add(self.count.wrapping_mul(1_000_003));
                self.count += 1;
                Flow { shaper: Shaper::default(), loss: Loss { rng: Rng(seed), bad: false } }
            });
            match f.shaper.pass(t, len, s.flow, s.flow_buf) {
                Some(x) => at = x,
                None => return Fate::Overflow,
            }
            loss = &mut f.loss;
        }
        match self.all.pass(t, len, s.rate, s.rate_buf) {
            Some(x) => at = at.max(x),
            None => return Fate::Overflow,
        }
        if loss.hit(s) { Fate::Lost } else { Fate::Pass(at) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(sport: u16, dport: u16, len: usize) -> Vec<u8> {
        let mut p = vec![0; len];
        (p[0], p[9]) = (0x45, 17);
        p[12..20].copy_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2]);
        p[20..22].copy_from_slice(&sport.to_be_bytes());
        p[22..24].copy_from_slice(&dport.to_be_bytes());
        p
    }
    fn v6(sport: u16, next: u8) -> Vec<u8> {
        let mut p = vec![0; 100];
        (p[0], p[6], p[23], p[39]) = (0x60, next, 1, 2);
        p[40..42].copy_from_slice(&sport.to_be_bytes());
        p
    }

    #[test]
    fn flows_are_told_apart() {
        let k = flow_key(&v4(1, 2, 100));
        assert_eq!(k, flow_key(&v4(1, 2, 1000)));
        assert_ne!(k, flow_key(&v4(2, 2, 100)));
        assert_ne!(k, flow_key(&v4(1, 3, 100)));
        let mut tcp = v4(1, 2, 100);
        tcp[9] = 6;
        assert_ne!(k, flow_key(&tcp));
        // 分片不看端口：后面的分片没有端口，要和第一片归在一起。
        let mut frag = [v4(1, 2, 100), v4(7, 8, 100)];
        frag[0][6] = 0x20;
        frag[1][7] = 185;
        assert_eq!(flow_key(&frag[0]), flow_key(&frag[1]));
        // 带选项的头
        let mut long = v4(0, 0, 100);
        long[0] = 0x46;
        long[24..28].copy_from_slice(&[0, 1, 0, 2]);
        assert_eq!(flow_key(&long), k);
        assert_ne!(flow_key(&v6(1, 17)), flow_key(&v6(2, 17)));
        assert_eq!(flow_key(&v6(1, 58)), flow_key(&v6(2, 58)));
        let mut far = v6(1, 17);
        far[24] = 1;
        assert_ne!(flow_key(&far), flow_key(&v6(1, 17)));
    }

    #[test]
    fn garbage_is_harmless() {
        let mut rng = Rng(1);
        let mut g = Gate::new(true, 1);
        let s = Shape { flow: 1e6, flow_buf: 24e3, loss: 0.1, burst: 2.0, ..Default::default() };
        for i in 0..200_000 {
            let mut p: Vec<u8> = (0..rng.below(70)).map(|_| rng.next() as u8).collect();
            if let (Some(b), true) = (p.first_mut(), i % 4 > 0) {
                *b = [0x45, 0x4f, 0x60][i % 4 - 1];
            }
            g.admit(i as f64 * 1e-6, &p, &s);
        }
        assert!(g.count > FLOWS as u64);
        assert!(g.flows.unwrap().len() <= FLOWS);
    }

    /// 以给定倍数的速率灌入 secs 秒，返回（送达字节，最长排队，丢弃个数）。
    fn flood(g: &mut Gate, s: &Shape, from: f64, secs: f64, load: f64, pkt: &[u8]) -> (f64, f64, usize) {
        let step = pkt.len() as f64 / (s.rate.max(s.flow) * load);
        let (mut sent, mut worst, mut full) = (0.0, 0.0f64, 0);
        for i in 0..(secs / step) as usize {
            let t = from + i as f64 * step;
            match g.admit(t, pkt, s) {
                Fate::Pass(at) => {
                    sent += pkt.len() as f64;
                    worst = worst.max(at - t);
                }
                Fate::Overflow => full += 1,
                _ => unreachable!(),
            }
        }
        (sent, worst, full)
    }

    #[test]
    fn rate_and_queue_limits() {
        let pkt = v4(1, 2, 1500);
        for per_flow in [false, true] {
            let s = Shape { rate: 125e6, rate_buf: 6.25e6, ..Default::default() };
            let mut g = Gate::new(per_flow, 1);
            let (sent, worst, full) = flood(&mut g, &s, 0.0, 2.0, 1.25, &pkt);
            assert!((sent / (2.0 * 125e6 + 6.25e6) - 1.0).abs() < 0.001, "{sent}");
            assert!((worst - 0.05).abs() < 1e-4 && full > 0);
            // 低于限速时不排队；包与包之间只差自己的发送时间。
            let (_, worst, full) = flood(&mut g, &s, 10.0, 1.0, 0.8, &pkt);
            assert!(worst < 1.3e-5 && full == 0, "{worst}");
            // 速率减半：积压的字节数不变，排队时间加倍。
            flood(&mut g, &s, 20.0, 1.0, 1.25, &pkt);
            let half = Shape { rate: 62.5e6, ..s };
            assert_eq!(g.change(21.001, &s, &half), 2.0);
            let Fate::Pass(at) = g.admit(21.001, &pkt, &half) else { panic!() };
            assert!((at - 21.001 - 0.098).abs() < 2e-4, "{at}");
            // 改为不限速之后立即通过，再改回来时没有积压。
            assert_eq!(g.change(21.002, &half, &Shape::default()), 0.0);
            assert_eq!(g.admit(21.002, &pkt, &Shape::default()), Fate::Pass(21.002));
            assert_eq!(g.change(21.003, &Shape::default(), &s), 1.0);
            assert!(matches!(g.admit(21.003, &pkt, &s), Fate::Pass(x) if x < 21.0031));
        }
    }

    #[test]
    fn each_flow_has_its_own_limit() {
        let s = Shape { flow: 1.25e6, flow_buf: 62.5e3, ..Default::default() };
        let mut g = Gate::new(true, 1);
        let (sent, worst, _) = flood(&mut g, &s, 0.0, 1.0, 3.0, &v4(1, 2, 1000));
        assert!((sent - 1.3125e6).abs() < 3e3 && (worst - 0.05).abs() < 1e-3);
        // 第一条流排着队，别的流不受影响。
        assert!(matches!(g.admit(1.0, &v4(9, 2, 1000), &s), Fate::Pass(x) if x < 1.001));
        assert_eq!(g.admit(1.0, &v4(1, 2, 1000), &Shape { cut: true, ..s }), Fate::Cut);
        assert_eq!(g.count, 2);
        // 每条流的限速加倍，第一条流的排队时间减半；没有改动时不变。
        let fast = Shape { flow: 2.5e6, flow_buf: 125e3, ..s };
        assert_eq!((g.change(1.0, &s, &s), g.change(1.0, &s, &fast)), (1.0, 0.5));
        assert!(matches!(g.admit(1.0, &v4(1, 2, 1000), &fast), Fate::Pass(x) if (x - 1.025).abs() < 2e-3));
        g.change(1.0, &fast, &s);
        // 断开过之后，两条流都不再有积压，也不算新的流。
        g.clear();
        assert!([1, 9].iter().all(|&p| matches!(g.admit(1.0, &v4(p, 2, 1000), &s), Fate::Pass(x) if x < 1.001)));
        assert_eq!(g.count, 2);
        // 总限速对所有流合计。
        let s = Shape { rate: 2.5e6, rate_buf: 24e3, ..s };
        let mut g = Gate::new(true, 1);
        let mut sent = 0;
        for i in 0..10_000 {
            let ok = g.admit(i as f64 * 1e-4, &v4(i % 10, 2, 1000), &s);
            sent += matches!(ok, Fate::Pass(_)) as u32;
        }
        assert!((2500..2540).contains(&sent), "{sent}");
    }

    #[test]
    fn loss_matches_the_request() {
        for (loss, burst) in [(0.0, 1.0), (0.01, 1.0), (0.05, 1.0), (0.05, 5.0), (0.3, 3.0), (0.6, 2.0), (1.0, 1.0), (1.0, 5.0)] {
            let s = Shape { loss, burst, ..Default::default() };
            let mut g = Gate::new(false, 3);
            let (n, mut lost, mut runs, mut last) = (1_000_000, 0, 0, false);
            for _ in 0..n {
                let x = g.admit(0.0, &[0; 100], &s) == Fate::Lost;
                lost += x as u32;
                runs += (x && !last) as u32;
                last = x;
            }
            assert!((lost as f64 / n as f64 - loss).abs() <= loss * 0.03, "{loss} {lost}");
            if burst > 1.0 && loss < 1.0 {
                assert!((lost as f64 / runs as f64 / burst - 1.0).abs() < 0.03, "{burst} {lost} {runs}");
            }
        }
    }

    /// 同一种子结果相同；不同种子、不同的流互不相同。
    #[test]
    fn seeds_decide_everything() {
        let s = Shape { loss: 0.3, burst: 1.0, ..Default::default() };
        let run = |seed, port| {
            let mut g = Gate::new(true, seed);
            g.admit(0.0, &v4(100, 2, 50), &s);
            (0..64).map(|_| g.admit(0.0, &v4(port, 2, 50), &s) == Fate::Lost).collect::<Vec<_>>()
        };
        assert_eq!(run(1, 5), run(1, 5));
        assert_ne!(run(1, 5), run(2, 5));
        assert_ne!(run(1, 5), run(1, 100));
    }
}
