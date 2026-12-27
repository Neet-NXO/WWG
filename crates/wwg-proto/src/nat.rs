//! NAT 判断、打洞时间表和保活间隔。只决定策略，收发由上层完成。
//!
//! 每个对端一次打洞用一个 `Punch`，双方收到控制器给出的对方端点后同时开始。上层按它的指示从第几个
//! 套接字向哪里发 PUNCH 或 PING；收到对方经认证的包就算成功，丢弃 `Punch` 并关闭其余套接字。
use std::net::SocketAddr;
use wwg_base::{Rng, rand_range};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// 没有地址转换。前面仍可能有防火墙。
    Open,
    /// 映射与目的地址无关（NAT1 到 NAT3）。
    Cone,
    /// 每个目的地址用不同的外部端口（NAT4）。
    Symmetric,
    /// 观察不足。按 Cone 处理。
    Unknown,
}

/// 一次观察：从 local 发往反射端口 via，对方看到的来源是 mapped。
#[derive(Clone, Copy, Debug)]
pub struct Seen {
    /// 套接字的实际本机地址，不能是 0.0.0.0。
    pub local: SocketAddr,
    pub via: SocketAddr,
    pub mapped: SocketAddr,
}

/// 一端的 NAT 情况，经控制器交换。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Nat {
    pub kind: Kind,
    /// 仅 Symmetric：外部端口逐个递增（或递减）的步长；0 表示没有规律。
    pub step: i16,
    /// 最近产生的外部端点。
    pub public: Option<SocketAddr>,
}

/// 端口差在这个范围内才算有规律。随机分配时，碰巧这么近的机会约为千分之二。
const NEAR: i32 = 64;

/// 由观察结果判断 NAT 类型。seen 按时间先后排列，IPv4 和 IPv6 分开判断。
/// 要得出结论，至少要从同一个套接字问两个不同的反射端口。
pub fn detect(seen: &[Seen]) -> Nat {
    let mut kind = Kind::Unknown;
    for (k, a) in seen.iter().enumerate() {
        for b in seen[..k].iter().filter(|b| b.local == a.local && b.via != a.via) {
            if b.mapped != a.mapped {
                kind = Kind::Symmetric;
            } else if kind == Kind::Unknown {
                kind = Kind::Cone;
            }
        }
    }
    if kind != Kind::Symmetric && !seen.is_empty() && seen.iter().all(|s| s.local == s.mapped) {
        kind = Kind::Open;
    }
    // 重复的观察没有产生新映射，既不参与找规律，也不能当作最近的端口。
    let fresh = |k: &usize| !seen[..*k].iter().any(|b| (b.local, b.via, b.mapped) == (seen[*k].local, seen[*k].via, seen[*k].mapped));
    let list: Vec<SocketAddr> = (0..seen.len()).filter(fresh).map(|k| seen[k].mapped).collect();
    let step = if kind == Kind::Symmetric { step(&list) } else { 0 };
    Nat { kind, step, public: list.last().copied() }
}

/// 相邻两个新映射的端口差：都很小且同向时，取它们的最大公约数作为步长。
/// 不要求完全相等，因为同一个 NAT 后面的其他设备也会占用中间的端口。
fn step(list: &[SocketAddr]) -> i16 {
    let mut step = 0;
    for w in list.windows(2) {
        let d = w[1].port() as i32 - w[0].port() as i32;
        if w[0].ip() != w[1].ip() || d == 0 || d.abs() > NEAR || d.signum() * step < 0 {
            return 0;
        }
        let (mut a, mut b) = (d.abs(), step.abs());
        while b != 0 {
            (a, b) = (b, a % b);
        }
        step = a * d.signum();
    }
    step as i16
}

/// 对全部候选端点发几轮，各轮开始的时刻。
const ROUNDS: [f64; 6] = [0.0, 0.2, 0.5, 1.0, 2.0, 4.0];
/// 端口试探开始的时刻。多数情况前几轮就能连通，不必打开几百个套接字。
const SPRAY_AT: f64 = 0.8;
/// 端口试探最长持续这么久。
const SPRAY: f64 = 20.0;
/// 随机端口探测的平均间隔。
const GAP: f64 = 0.01;
/// NAT4 一侧的映射保持这么久就重发一次；常见的单向 UDP 映射至少保留 30 秒。
const KEEP: f64 = 8.0;
/// 双侧 NAT4 按预测端口试的包数。
const PREDICT: u32 = 512;
/// 预测时允许双方的端口计数一共偏差这么多个。
const DRIFT: u32 = 64;
/// 探测的端口范围。NAT 不会把低端口分给普通流量。
const LOW: u16 = 1024;
const PORTS: u32 = 65536 - LOW as u32;
/// 最多向这么多个候选端点发，免得被人利用去打第三方。
const MOST: usize = 16;

/// 要发的一个包。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shot {
    /// 从第几个套接字发。0 是平常使用的那个，其余在第一次用到时打开。
    pub socket: u16,
    pub to: SocketAddr,
}
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Next {
    /// 现在就发。
    Shot(Shot),
    /// 到这个时刻再来。
    Wait(f64),
    /// 没有成功：关闭多开的套接字，到这个时刻重新收集端点，再开始新的一次。
    Failed(f64),
}

enum Spray {
    None,
    /// 本机是 NAT4：每个套接字向对方的同一个端点发，各得到一个外部端口。
    Open {
        to: SocketAddr,
        sockets: u16,
        gap: f64,
    },
    /// 对方是 NAT4：向它的随机端口发。每个端口一个比特，不重复。
    Guess {
        to: SocketAddr,
        used: Vec<u64>,
    },
    /// 双方都是 NAT4：向预测的端口发。
    Predict {
        to: SocketAddr,
        step: i32,
        sweep: bool,
    },
}

pub struct Punch {
    rng: Rng,
    start: f64,
    ends: Vec<SocketAddr>,
    round: usize,
    index: usize,
    round_at: f64,
    spray: Spray,
    count: u32,
    spray_at: f64,
    /// 放弃的时刻和下次再试的时刻。
    end: Option<(f64, f64)>,
}

impl Punch {
    /// ends：对方的全部候选端点（局域网、IPv6、反射得到的、端口映射的）。mobile：手机上少开套接字。
    /// rng 用系统随机数做种子。
    pub fn new(now: f64, me: &Nat, peer: &Nat, ends: &[SocketAddr], mobile: bool, rng: Rng) -> Punch {
        let mut list: Vec<SocketAddr> = vec![];
        for e in peer.public.iter().chain(ends).filter(|e| usable(e)) {
            if list.len() < MOST && !list.contains(e) {
                list.push(*e);
            }
        }
        let hard = |n: &Nat| n.kind == Kind::Symmetric;
        let to = peer.public.filter(usable);
        let spray = match (hard(me), hard(peer), to, me.public) {
            (true, false, Some(to), _) => {
                let sockets = if mobile { 64 } else { 256 };
                Spray::Open { to, sockets, gap: 1.0 / sockets as f64 }
            }
            (false, true, Some(to), _) => Spray::Guess { to, used: vec![0; PORTS.div_ceil(64) as usize] },
            // 双方要有一个约定：一方固定按顺序，另一方试探偏差。按端点大小决定，双方结论一致。
            (true, true, Some(to), Some(from)) if me.step != 0 && peer.step != 0 => Spray::Predict { to, step: peer.step as i32, sweep: from < to },
            _ => Spray::None,
        };
        let spray_at = if matches!(spray, Spray::None) { f64::INFINITY } else { now + SPRAY_AT };
        Punch { rng, start: now, ends: list, round: 0, index: 0, round_at: now, spray, count: 0, spray_at, end: None }
    }

    /// 只向已知的端点各发几个包，不试探几百个端口。
    pub fn plain(&self) -> bool {
        matches!(self.spray, Spray::None)
    }
    /// 反复调用，直到返回的不是 `Shot`。
    pub fn poll(&mut self, now: f64) -> Next {
        if now >= self.round_at && self.round < ROUNDS.len() {
            if let Some(&to) = self.ends.get(self.index) {
                self.index += 1;
                self.round_at = now + self.rng.range(0.002, 0.02);
                return Next::Shot(Shot { socket: 0, to });
            }
            (self.index, self.round) = (0, self.round + 1);
            self.round_at = match ROUNDS.get(self.round) {
                Some(t) if !self.ends.is_empty() => now.max(self.start + t * self.rng.range(0.8, 1.2)),
                _ => f64::INFINITY,
            };
        }
        if now >= self.spray_at {
            // 事件循环偶尔迟到时补上，但不一次补太多。
            let at = self.spray_at.max(now - 0.05);
            if let Some((shot, gap)) = self.spray(now) {
                self.spray_at = at + gap * self.rng.range(0.2, 1.8);
                return Next::Shot(shot);
            }
            self.spray_at = f64::INFINITY;
        }
        let next = self.round_at.min(self.spray_at);
        if next.is_finite() {
            return Next::Wait(next);
        }
        // 最后几个包也可能有回音，等一会儿再放弃。
        let (end, retry) = *self.end.get_or_insert_with(|| (now + 1.0, now + self.rng.range(300.0, 1200.0)));
        if now < end { Next::Wait(end) } else { Next::Failed(retry) }
    }

    fn spray(&mut self, now: f64) -> Option<(Shot, f64)> {
        if now >= self.start + SPRAY_AT + SPRAY {
            return None;
        }
        let k = self.count;
        self.count += 1;
        match &mut self.spray {
            Spray::None => None,
            Spray::Open { to, sockets, gap } => {
                let n = *sockets as u32;
                let gap = if k < n { *gap } else { KEEP / n as f64 };
                Some((Shot { socket: (k % n) as u16, to: *to }, gap))
            }
            Spray::Guess { to, used } => loop {
                let p = self.rng.below(PORTS as u64) as usize;
                if used[p / 64] >> (p % 64) & 1 == 0 {
                    used[p / 64] |= 1 << (p % 64);
                    to.set_port(LOW + p as u16);
                    return Some((Shot { socket: 0, to: *to }, GAP));
                }
            },
            // 本机的第 k 个包占用自己的第 k 个新端口，也发往对方的第 k 个新端口，两边正好对上。
            // 双方的计数会因为其他流量错开几个，所以由一方逐步改变偏差，每个偏差试两次。
            Spray::Predict { to, step, sweep } => {
                if k >= PREDICT {
                    return None;
                }
                let off = if *sweep { k / 2 % DRIFT } else { 0 };
                let port = to.port() as i32 - LOW as i32 + *step * (k + 1 + off) as i32;
                let to = SocketAddr::new(to.ip(), LOW + port.rem_euclid(PORTS as i32) as u16);
                // 一遍试完换一个套接字：重复的目的端口不会占用新端口，计数就乱了。
                Some((Shot { socket: (k / (2 * DRIFT)) as u16, to }, GAP))
            }
        }
    }
}

/// 能作为打洞目标的端点。
fn usable(a: &SocketAddr) -> bool {
    let ip = a.ip().to_canonical();
    a.port() != 0 && !ip.is_unspecified() && !ip.is_loopback() && !crate::ip::is_group(ip)
}

/// 保活间隔的自适应：从 25 秒的映射寿命估计开始，稳定后逐步试更长的，映射失效就退回。
/// 每条需要维持映射的路径一个，网络变化后重新建立。
#[derive(Clone, Debug)]
pub struct Keepalive {
    /// 当前估计的映射寿命 T_nat。
    life: f64,
    /// 静默这么久之后映射仍在。
    good: f64,
    /// 静默这么久之后映射没了。
    bad: f64,
    streak: u32,
}
/// 再长也不超过这么多秒，否则对方掉线要很久才能发现。
const LONGEST: f64 = 300.0;
const SHORTEST: f64 = 10.0;

impl Default for Keepalive {
    fn default() -> Self {
        Keepalive { life: 25.0, good: 0.0, bad: f64::INFINITY, streak: 0 }
    }
}
impl Keepalive {
    /// 静默多久之后发下一个保活包。每次重新取，长度随机；期间有收发就从头计。
    pub fn interval(&self) -> f64 {
        rand_range(0.5, 0.9) * self.life
    }
    /// 静默 idle 秒之后，映射还在：有回音，而且对方看到的来源端点没有变。
    pub fn alive(&mut self, idle: f64) {
        self.good = self.good.max(idle);
        if idle < 0.5 * self.life {
            return;
        }
        self.streak += 1;
        let longer = (self.life * 1.2).min(LONGEST);
        // 接近已知会失效的长度时很少再试：每失败一次，对端就有一段时间联系不上本机。
        if self.streak >= if longer <= self.bad { 3 } else { 200 } {
            (self.life, self.streak) = (longer, 0);
            if longer > self.bad {
                self.bad = f64::INFINITY;
            }
        }
    }
    /// 静默 idle 秒之后，映射没了：没有回音，或来源端点变了。
    pub fn expired(&mut self, idle: f64) {
        self.bad = idle;
        self.good = if self.good < idle { self.good } else { 0.0 }; // 自相矛盾，说明 NAT 重启过或行为变了
        self.life = self.good.max(0.8 * idle).clamp(SHORTEST, LONGEST);
        self.streak = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, HashMap, HashSet};

    fn at(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }
    fn seen(list: &[(&str, &str, &str)]) -> Vec<Seen> {
        list.iter().map(|x| Seen { local: at(x.0), via: at(x.1), mapped: at(x.2) }).collect()
    }

    #[test]
    fn detection() {
        let (l, r1, r2, r3) = ("192.168.1.2:5000", "9.9.9.9:1000", "9.9.9.9:2000", "8.8.8.8:1000");
        let kind = |x: &[(&str, &str, &str)]| {
            let n = detect(&seen(x));
            (n.kind, n.step)
        };
        assert_eq!(detect(&[]), Nat { kind: Kind::Unknown, step: 0, public: None });
        assert_eq!(kind(&[(l, r1, "1.1.1.1:7000")]), (Kind::Unknown, 0));
        assert_eq!(kind(&[(l, r1, "1.1.1.1:7000"), (l, r1, "1.1.1.1:7000")]), (Kind::Unknown, 0));
        assert_eq!(kind(&[(l, r1, "1.1.1.1:7000"), (l, r2, "1.1.1.1:7000")]), (Kind::Cone, 0));
        assert_eq!(kind(&[("5.5.5.5:5000", r1, "5.5.5.5:5000")]), (Kind::Open, 0));
        // 地址相同但端口被改写，不算开放
        assert_eq!(kind(&[("5.5.5.5:5000", r1, "5.5.5.5:5001"), ("5.5.5.5:5000", r2, "5.5.5.5:5001")]), (Kind::Cone, 0));
        // 固定步长，中间夹有别的设备占用的端口；重复观察同一映射不影响
        let list = [(l, r1, "1.1.1.1:7000"), (l, r2, "1.1.1.1:7002"), (l, r1, "1.1.1.1:7000"), (l, r3, "1.1.1.1:7008"), (l, r2, "1.1.1.1:7002")];
        assert_eq!(kind(&list), (Kind::Symmetric, 2));
        assert_eq!(detect(&seen(&list)).public, Some(at("1.1.1.1:7008")));
        assert_eq!(kind(&[(l, r1, "1.1.1.1:7000"), (l, r2, "1.1.1.1:6999")]), (Kind::Symmetric, -1));
        for bad in ["1.1.1.1:45000", "1.1.1.2:7001"] {
            assert_eq!(kind(&[(l, r1, "1.1.1.1:7000"), (l, r2, bad)]), (Kind::Symmetric, 0));
        }
        // 方向不一致
        assert_eq!(kind(&[(l, r1, "1.1.1.1:7000"), (l, r2, "1.1.1.1:7001"), (l, r3, "1.1.1.1:6999")]), (Kind::Symmetric, 0));
        // 一个套接字已证明是 NAT4，另一个碰巧相同也不改变结论
        let m = "192.168.1.2:5001";
        assert_eq!(kind(&[(l, r1, "1.1.1.1:7000"), (l, r2, "1.1.1.1:45000"), (m, r1, "1.1.1.1:9"), (m, r2, "1.1.1.1:9")]).0, Kind::Symmetric);
    }

    /// 仿真的 NAT：按目的地址和端口过滤。
    struct Gate {
        ip: &'static str,
        /// None：映射与目的无关。Some(0)：随机端口。Some(n)：每个新映射加 n。
        symmetric: Option<i32>,
        /// 每个新映射之前，其他设备平均占用几个端口。
        noise: f64,
        port: i32,
        map: HashMap<(u16, Option<SocketAddr>), u16>,
        open: HashSet<(u16, SocketAddr)>,
        taken: HashSet<u16>,
        rng: Rng,
    }
    impl Gate {
        fn new(ip: &'static str, symmetric: Option<i32>, noise: f64, seed: u64) -> Gate {
            let mut rng = Rng(seed);
            Gate { ip, symmetric, noise, port: 20_000 + rng.below(20_000) as i32, map: HashMap::new(), open: HashSet::new(), taken: HashSet::new(), rng }
        }
        fn out(&mut self, socket: u16, to: SocketAddr) -> SocketAddr {
            let key = (socket, self.symmetric.map(|_| to));
            let port = match self.map.get(&key) {
                Some(p) => *p,
                None => {
                    let p = loop {
                        let p = match self.symmetric {
                            None | Some(0) => LOW + self.rng.below(PORTS as u64) as u16,
                            Some(n) => {
                                self.port += n * (1 + (self.rng.unit() < self.noise) as i32);
                                self.port as u16
                            }
                        };
                        if self.taken.insert(p) {
                            break p;
                        }
                    };
                    self.map.insert(key, p);
                    p
                }
            };
            self.open.insert((port, to));
            SocketAddr::new(self.ip.parse().unwrap(), port)
        }
        /// 收集端点：问三个反射端口。
        fn observe(&mut self) -> Nat {
            let local = at("192.168.0.2:4000");
            let list: Vec<Seen> = (1..4u16)
                .map(|k| {
                    let via = SocketAddr::new([9, 9, 9, 9].into(), k * 1000);
                    Seen { local, via, mapped: self.out(0, via) }
                })
                .collect();
            detect(&list)
        }
    }

    struct Outcome {
        /// 打通的时刻，None 表示双方都放弃了。
        time: Option<f64>,
        shots: [usize; 2],
        sockets: usize,
        /// 双方放弃的时刻。
        end: f64,
    }
    fn meet(gates: &mut [Gate; 2], mobile: bool, loss: f64, seed: u64) -> Outcome {
        let mut rng = Rng(seed);
        let nats = [gates[0].observe(), gates[1].observe()];
        let begin = 10.0;
        let mut p = [0, 1].map(|i| Punch::new(begin, &nats[i], &nats[1 - i], &[at("192.168.7.7:4000")], mobile, Rng(seed * 2 + i as u64)));
        // 两边不会同时开始
        let mut wake = [begin, begin + rng.range(0.0, 0.2)];
        p[1].start = wake[1];
        (p[1].round_at, p[1].spray_at) = (wake[1], p[1].spray_at + wake[1] - begin);
        let mut sky: BTreeMap<(u64, u64), (usize, SocketAddr, SocketAddr)> = BTreeMap::new();
        let mut o = Outcome { time: None, shots: [0; 2], sockets: 0, end: 0.0 };
        loop {
            let i = (wake[1] < wake[0]) as usize;
            let next = sky.first_key_value().map_or(f64::INFINITY, |x| x.0.0 as f64 / 1e6);
            if next <= wake[i] && next.is_finite() {
                let (_, (from, src, dst)) = sky.pop_first().unwrap();
                let far = &gates[1 - from];
                if dst.ip().to_string() == far.ip && far.open.contains(&(dst.port(), src)) {
                    o.time = Some(next - begin);
                    return o;
                }
                continue;
            }
            let now = wake[i];
            if now == f64::INFINITY {
                return o;
            }
            match p[i].poll(now) {
                Next::Shot(s) => {
                    o.shots[i] += 1;
                    o.sockets = o.sockets.max(s.socket as usize + 1);
                    let src = gates[i].out(s.socket, s.to);
                    if rng.unit() >= loss {
                        sky.insert((((now + 0.05) * 1e6) as u64, rng.next()), (i, src, s.to));
                    }
                }
                Next::Wait(t) => {
                    assert!(t > now);
                    wake[i] = t;
                }
                Next::Failed(retry) => {
                    assert!((299.0..1200.0).contains(&(retry - now)));
                    (o.end, wake[i]) = (now - begin, f64::INFINITY);
                }
            }
        }
    }

    #[test]
    fn plain_nat_meets_in_a_few_rounds() {
        for seed in 0..300 {
            let mut g = [Gate::new("1.1.1.1", None, 0.0, seed), Gate::new("2.2.2.2", None, 0.0, seed + 1000)];
            let o = meet(&mut g, false, 0.1, seed);
            assert!(o.time.unwrap() < 3.0 && o.sockets == 1);
        }
    }

    /// 规范 7.3 的表：NAT4 一侧已有 256 个随机外部端口时，发出若干个探测后的成功率。
    #[test]
    fn birthday_table() {
        let cone = Nat { kind: Kind::Cone, step: 0, public: Some(at("1.1.1.1:5000")) };
        let hard = Nat { kind: Kind::Symmetric, step: 0, public: Some(at("2.2.2.2:6000")) };
        const TRIALS: usize = 4000;
        let mut hits = vec![];
        for seed in 0..TRIALS as u64 {
            let mut rng = Rng(seed + 1_000_000);
            let mut holes = HashSet::new();
            while holes.len() < 256 {
                holes.insert(LOW + rng.below(PORTS as u64) as u16);
            }
            let (mut p, mut now, mut tried) = (Punch::new(0.0, &cone, &hard, &[], false, Rng(seed)), 0.0, HashSet::new());
            hits.push(loop {
                match p.poll(now) {
                    Next::Shot(s) if s.to == at("2.2.2.2:6000") && tried.is_empty() => {} // 平常的几轮
                    Next::Shot(s) => {
                        if now < SPRAY_AT || s.to.port() == 6000 {
                            continue;
                        }
                        assert!(tried.insert(s.to.port()), "端口重复");
                        assert!(s.to.port() >= LOW && s.socket == 0);
                        if holes.contains(&s.to.port()) {
                            break Some(tried.len());
                        }
                    }
                    Next::Wait(t) => now = t,
                    Next::Failed(_) => {
                        // 约每秒 100 个，共 20 秒
                        assert!((1850..2150).contains(&tried.len()) && now < 22.5, "{} {now}", tried.len());
                        break None;
                    }
                }
            });
        }
        for (n, want) in [(174, 0.50), (256, 0.64), (1024, 0.983)] {
            let got = hits.iter().filter(|h| h.is_some_and(|h| h <= n)).count() as f64 / TRIALS as f64;
            println!("{n} 个探测：成功率 {:.1}%，规范 {:.1}%", got * 100.0, want * 100.0);
            assert!((got - want).abs() < 0.025);
        }
        assert!(hits.iter().filter(|h| h.is_none()).count() < TRIALS / 200);
    }

    #[test]
    fn one_side_symmetric() {
        for (mobile, least, sockets) in [(false, 0.99, 256), (true, 0.75, 64)] {
            let (mut ok, mut total) = (0, 0.0);
            for seed in 0..300 {
                let mut g = [Gate::new("1.1.1.1", Some(0), 0.0, seed), Gate::new("2.2.2.2", None, 0.0, seed + 1000)];
                if seed % 2 == 1 {
                    g.reverse();
                }
                let o = meet(&mut g, mobile, 0.05, seed);
                assert!(o.sockets <= sockets && o.shots.iter().all(|n| *n < 2300));
                match o.time {
                    Some(t) => (ok, total) = (ok + 1, total + t),
                    None => assert!(o.end < 22.5),
                }
            }
            println!("单侧 NAT4，{sockets} 个套接字：成功 {ok} / 300，平均 {:.1} 秒", total / ok as f64);
            assert!(ok as f64 >= 300.0 * least);
        }
    }

    #[test]
    fn both_symmetric() {
        for (a, b, noise) in [(1, 1, 0.0), (1, 2, 0.0), (-1, 4, 0.0), (1, 1, 0.03), (2, 1, 0.1)] {
            let (mut ok, mut total) = (0, 0.0);
            for seed in 0..100 {
                let mut g = [Gate::new("1.1.1.1", Some(a), noise, seed), Gate::new("2.2.2.2", Some(b), noise, seed + 1000)];
                if let Some(t) = meet(&mut g, false, 0.05, seed).time {
                    (ok, total) = (ok + 1, total + t);
                }
            }
            println!("双侧 NAT4，步长 {a} 和 {b}，干扰 {noise}：成功 {ok} / 100，平均 {:.1} 秒", total / ok as f64);
            assert!(ok >= 90);
        }
        // 没有规律：只试平常的端点，很快放弃，不多开套接字
        for steps in [(0, 0), (0, 1), (1, 0)] {
            let mut g = [Gate::new("1.1.1.1", Some(steps.0), 0.0, 1), Gate::new("2.2.2.2", Some(steps.1), 0.0, 2)];
            let o = meet(&mut g, false, 0.0, 3);
            assert!(o.time.is_none() && o.end < 7.0 && o.sockets == 1 && o.shots[0] <= 12);
        }
    }

    /// 端点来自对端：内容再怪也不能崩溃，不能对第三方大量发包。
    #[test]
    fn hostile_endpoints() {
        let mut rng = Rng(1);
        for k in 0..300 {
            let mut end = || {
                let ip = match rng.below(2) {
                    0 => [rng.next() as u8, 0, 0, rng.next() as u8].into(),
                    _ => [0u16, 0, 0, 0, 0, 0xFFFF, rng.next() as u16, 1].into(),
                };
                SocketAddr::new(ip, rng.below(3) as u16 * 32767)
            };
            let ends: Vec<_> = (0..200).map(|_| end()).collect();
            let kinds = [Kind::Open, Kind::Cone, Kind::Symmetric, Kind::Unknown];
            let nat = |k: usize, public| Nat { kind: kinds[k % 4], step: [0, 1, i16::MIN, i16::MAX][k / 4 % 4], public };
            let (me, peer) = (nat(k, Some(end())), nat(k / 16, (k % 3 > 0).then(end)));
            let (mut p, mut now, mut n) = (Punch::new(0.0, &me, &peer, &ends, k % 2 == 0, Rng(k as u64)), 0.0, 0);
            loop {
                match p.poll(now) {
                    Next::Shot(s) => {
                        assert!(usable(&s.to) && s.to.port() != 0);
                        n += 1;
                    }
                    Next::Wait(t) => now = t,
                    Next::Failed(_) => break,
                }
            }
            assert!(n < 2400 && p.ends.len() <= MOST);
        }
        let me = Nat { kind: Kind::Unknown, step: 0, public: None };
        assert!(matches!(Punch::new(5.0, &me, &me, &[], false, Rng(1)).poll(5.0), Next::Wait(t) if t == 6.0));
    }

    /// 任何 NAT 组合、任何唤醒时机（包括事件循环卡住几秒），都不会停不下来，也不会一次发出一大批。
    #[test]
    fn pace() {
        for seed in 0..2000 {
            let mut rng = Rng(seed);
            let kinds = [Kind::Open, Kind::Cone, Kind::Symmetric, Kind::Unknown];
            let mut nat = |ip: [u8; 4]| Nat {
                kind: kinds[rng.below(4) as usize],
                step: rng.next() as i16 >> rng.below(16),
                public: Some((ip, 1 + rng.below(65535) as u16).into()),
            };
            let (me, peer) = (nat([1; 4]), nat([2; 4]));
            let ends: Vec<SocketAddr> = (0..rng.below(20)).map(|k| ([3, 3, 3, k as u8], 9).into()).collect();
            let mut p = Punch::new(1000.0, &me, &peer, &ends, seed % 3 == 0, Rng(seed));
            let (mut now, mut times) = (1000.0, vec![]);
            loop {
                match p.poll(now) {
                    Next::Shot(_) => times.push(now),
                    Next::Wait(t) => {
                        assert!(t >= now);
                        now = t + if seed % 2 == 0 && rng.below(50) == 0 { rng.range(0.0, 6.0) } else { 0.0 };
                    }
                    Next::Failed(_) => break,
                }
                assert!(times.len() < 2300 && now < 1040.0);
            }
            let most = |span: f64| (0..times.len()).map(|i| i + 1 - times.partition_point(|t| *t < times[i] - span)).max().unwrap_or(0);
            assert!(most(0.0) <= 40 && most(1.0) <= 340, "{} {}", most(0.0), most(1.0));
        }
    }

    #[test]
    fn keepalive_adapts() {
        for (real, floor) in [(16.0, 5.0), (30.0, 15.0), (60.0, 25.0), (125.0, 50.0), (1e9, 140.0)] {
            let (mut k, mut idle, mut n, mut lost, mut sum) = (Keepalive::default(), 0.0, 0, 0, 0.0);
            assert!((12.5..22.5).contains(&k.interval()));
            for _ in 0..1000 {
                idle += k.interval();
                if idle < real {
                    k.alive(idle);
                } else {
                    k.expired(idle);
                    lost += 1;
                }
                (n, sum, idle) = (n + 1, sum + idle, 0.0);
                assert!(k.interval() <= 0.9 * LONGEST);
            }
            let mean = sum / n as f64;
            println!("映射寿命 {real}：平均间隔 {mean:.0} 秒，失效 {lost} 次");
            assert!(mean > floor && lost <= 12);
        }
        // 偶然失效一次（例如路由器重启）不会永远停在短间隔
        let mut k = Keepalive::default();
        k.expired(12.0);
        assert!(k.interval() < 10.0);
        for _ in 0..1000 {
            k.alive(k.interval());
        }
        assert!(k.life > 100.0);
    }
}
