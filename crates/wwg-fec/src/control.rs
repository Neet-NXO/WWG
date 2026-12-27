//! 冗余控制：何时开启 FEC，发多少修复包，窗口多大。规则见《WWG FEC 设计与实现指南》第 4 节。

/// 满长包在外层链路上的字节数，用来在字节和包数之间折算。
const PKT: f64 = 1472.0;
/// 窗口包数上限。再大只快约 1%。
const W_MAX: f64 = 512.0;
/// 每个修复包平均至少混入这么多个源包。
const MIX: f64 = 64.0;
/// 允许平均多少秒漏补一次。
const MISS: f64 = 4.0;
/// 冗余倍数的上下限。放到 3 时，单核满载的冗余会升到 27% 至 45%，多出的编解码反而拖慢收发。
const MULT: (f64, f64) = (0.5, 1.8);
const STRIDE_MAX: f64 = 8.0;
/// 判断该不该开启时，丢包率取最近约这么多个包。
const RECENT: f64 = 1e5;
/// 判断该不该关闭时，每丢一个抵掉这么多个没有丢的：丢包率长期高于 1/700（约 0.14%）时怎么也攒不够。
const COST: f64 = 700.0;
/// 攒够这么多个没有丢的包就关闭。丢包率仍为 0.3% 时，连续这么多个都不丢的机会约为万分之一。
const CLEAN: f64 = 3000.0;
/// 成串丢包时，同样的丢包率下两次丢包隔得更远，要按每串的个数多等几倍，但不超过这么多倍：
/// 连着丢几十上百个的是中断，冗余补不了。
const RUN_MAX: f64 = 5.0;
/// 至少连续干净多少秒才关闭；关闭后不久又要开启的话逐次加倍，免得隔一阵丢一串的线路上反复开关。
const HOLD: (f64, f64) = (5.0, 60.0);
/// 编码窗口最多横跨这么多个编号。
pub const SPAN: u64 = (W_MAX * STRIDE_MAX) as u64;

/// 每次更新时的观测量。
#[derive(Clone, Copy, Debug, Default)]
pub struct Input {
    pub t: f64,
    pub dt: f64,
    pub srtt: f64,
    /// 正在使用的承载数。
    pub paths: usize,
    /// 各承载估计带宽之和，字节每秒。
    pub capacity: f64,
    /// 按带宽加权的丢包底噪与突发因子 κ。
    pub p0: f64,
    pub kappa: f64,
    /// 上次更新以来，得出结论的包数、其中丢失的个数、丢失分成几串，不含被判为拥塞的轮次。
    pub sent: f64,
    pub lost: f64,
    pub runs: f64,
    /// 源数据速率，字节每秒。
    pub used: f64,
    /// 两端中较忙的一端的线程占用率。
    pub busy: f64,
    /// 所有承载都还在启动阶段。
    pub fresh: bool,
    /// 下一个源包的编号。
    pub next_sid: u64,
    /// 用户允许 FEC，且当前承载会丢包（不是 TCP、TLS）。
    pub allowed: bool,
}

#[derive(Clone, Debug)]
pub struct Control {
    pub on: bool,
    /// 开启后的第一个源包；更早的包，对端可能已经不留了。
    pub from: u64,
    /// 每个源包对应多少个修复包。
    pub rho: f64,
    /// 窗口包数，关闭时为 0。
    pub w: usize,
    /// 交织深度。
    pub stride: usize,
    /// 每个重传包另外多发几份，使全部丢失的概率不超过万分之一。
    pub copies: usize,
    /// 每批数据之后最多补发的修复包。
    pub tail: f64,
    /// 带宽空闲程度：1 为基本空闲，0 为已用一半以上，此时不额外补发。
    pub room: f64,
    mult: f64,
    streak: u32,
    recent: (f64, f64), // 关闭期间，最近约 RECENT 个包里的总数和丢失数
    runs: (f64, f64),   // 最近几十串丢包：一共丢了几个，分成几串
    clean: f64,         // 开启期间攒下的没有丢的包，见 COST
    since: f64,         // 从何时开始攒的
    opened: f64,        // 上次开启的时刻
    seen: f64,          // 上次更新的时刻
    hold: f64,
    closed: f64, // 上次关闭的时刻
    last_miss: f64,
}
impl Default for Control {
    fn default() -> Self {
        Control {
            on: false,
            from: 0,
            rho: 0.0,
            w: 0,
            stride: 1,
            copies: 1,
            tail: 1.0,
            room: 1.0,
            mult: 1.0,
            streak: 0,
            recent: (0.0, 0.0),
            runs: (0.0, 0.0),
            clean: 0.0,
            since: 0.0,
            opened: 0.0,
            seen: 0.0,
            hold: HOLD.0,
            closed: f64::NEG_INFINITY,
            last_miss: 0.0,
        }
    }
}

/// 标准正态分布的上侧分位数。
fn z_upper(e: f64) -> f64 {
    let t = (-2.0 * e.ln()).sqrt();
    t - (2.515517 + 0.802853 * t + 0.010328 * t * t) / (1.0 + 1.432788 * t + 0.189269 * t * t + 0.001308 * t * t * t)
}

impl Control {
    pub fn update(&mut self, i: &Input) {
        let total = i.capacity.max(1.0);
        // 算力吃紧时不发额外的修复包：编码和解码都要占用收发的时间。
        self.room = if i.busy > 0.7 {
            0.0
        } else if i.fresh {
            1.0 // 仍在启动阶段说明还没碰到过上限，带宽视为空闲
        } else {
            (1.0 - 2.0 * i.used / total).clamp(0.0, 1.0)
        };
        self.seen = i.t;
        self.switch(i);
        if !self.on {
            (self.rho, self.w, self.stride) = (0.0, 0, 1);
            return;
        }
        let (p, k) = (i.p0, i.kappa.max(1.0));
        let pps = total / PKT;
        // 窗口按实际发送速率算：承载很多但内层还没跑满时，按总带宽算会让窗口横跨好几个往返，恢复太慢。
        let span = pps.min(1.25 * i.used / PKT) * i.srtt * 0.5;
        // 丢包成串时改用交织：每个修复包隔 stride 个包取一个，计算量不变，突发被摊到多个子码上。
        // κ = (1+λ)/(1−λ)，λ 为相邻包丢失的相关系数；隔 stride 个包后为 λ^stride，降到 0.3 即可。
        // 随机丢包不交织：跨度越大恢复越慢，丢 10% 时实测反而慢一到两成。
        // 相邻的包分散在多条承载上时，各承载的突发互不相干，相当于已经交织。
        let corr = ((k - 1.0) / (k + 1.0)).clamp(0.0, 0.99).powi(i.paths.max(1) as i32);
        let need = if corr > 0.3 { (0.3f64.ln() / corr.ln()).ceil() } else { 1.0 };
        self.stride = need.min((span / W_MAX).ceil()).clamp(1.0, STRIDE_MAX) as usize;
        self.w = (span / self.stride as f64).clamp(32.0, W_MAX) as usize;
        let corr = corr.powi(self.stride as i32);
        let k1 = (1.0 + corr) / (1.0 - corr);
        self.copies = ((1e-4f64.ln() / p.clamp(1e-4, 0.5).ln()).ceil() as usize).saturating_sub(1).clamp(1, 4);
        self.tail = (1.5 * (k + 1.0) / 2.0).max(1.0);
        let cwnd = (pps * i.srtt * (1.0 - p)).max(10.0);
        // 残余丢包目标：内层 CUBIC 还能跑满的丢包率，但不低于每 MISS 秒漏补一次。
        let eps = (1.07 * i.srtt / cwnd.powf(4.0 / 3.0)).max(1.0 / (pps * MISS)).min(1e-3);
        let margin = z_upper(eps) * (p * (1.0 - p) * k1 / self.w as f64).sqrt();
        // 按时间回落。按目标丢包率回落的话，1 Gbps 下几乎不动。
        self.mult = (self.mult * (-0.223 * i.dt / MISS).exp()).clamp(MULT.0, MULT.1);
        // 低于 1.05·p/(1−p) 时，修复包几乎全部浪费。
        self.rho = ((p + margin) / (1.0 - p) * self.mult).min(1.5).max(1.05 * p / (1.0 - p));
    }

    /// 近来的丢包另有原因，不代表线路。刚刚才开启的就是因为它们，立即关闭；开启已久的不受影响。
    pub fn forget(&mut self) {
        (self.recent, self.runs, self.streak) = ((0.0, 0.0), (0.0, 0.0), 0);
        if self.seen - self.opened <= HOLD.0 {
            (self.on, self.rho, self.w, self.stride) = (false, 0.0, 0, 1);
        }
    }

    /// 丢包率超过 0.2% 时开启。关闭不能也等这个平均值降下来：流量小的时候，早先丢的一批要过几分钟才会淡出。
    /// 改为数丢包之后有多少个没有丢，够多就说明线路已经恢复。
    fn switch(&mut self, i: &Input) {
        if i.runs > 0.0 {
            let k = 1.0 / (1.0 + i.runs / 50.0);
            self.runs = (self.runs.0 * k + i.lost, self.runs.1 * k + i.runs);
        }
        if !i.allowed {
            (self.on, self.streak) = (false, 0);
        } else if !self.on {
            let k = (-i.sent / RECENT).exp();
            let (n, l) = (self.recent.0 * k + i.sent, self.recent.1 * k + i.lost);
            self.recent = (n, l);
            // 减去的一项用来排除偶然波动。
            let lossy = l - 2.0 * (l * i.kappa).sqrt() > 0.002 * n && l >= 5.0;
            self.streak = if lossy { self.streak + 1 } else { 0 };
            if self.streak >= 3 {
                self.hold = if i.t - self.closed < HOLD.1 { (2.0 * self.hold).min(HOLD.1) } else { HOLD.0 };
                (self.on, self.from, self.mult, self.streak) = (true, i.next_sid, 1.0, 0);
                (self.clean, self.since, self.opened) = (0.0, i.t, i.t);
            }
        } else {
            self.clean = (self.clean + i.sent - COST * i.lost).max(0.0);
            if self.clean == 0.0 {
                self.since = i.t;
            }
            let run = (self.runs.0 / self.runs.1.max(1.0)).clamp(1.0, RUN_MAX);
            if self.clean >= CLEAN * run && i.t - self.since >= self.hold {
                (self.on, self.closed, self.recent) = (false, i.t, (0.0, 0.0));
            }
        }
    }

    /// 有包没能靠修复包补回。过半带宽的承载处于拥塞时不要调用：此时的丢包不代表链路。
    pub fn missed(&mut self, t: f64, srtt: f64) {
        if self.on && t - self.last_miss > srtt {
            self.mult *= 1.25;
            self.last_miss = t;
        }
    }

    /// 窗口为 w 个包时的混入间隔。运算量不随窗口增大；平均每个源包仍被 12 个以上的修复包覆盖，
    /// 恢复能力与全部混入几乎相同。速率低时多混一些：恢复所需的包数减半以上，而总运算量仍然不大。
    pub fn gap(&self, w: u64, used: f64) -> u64 {
        let most = (used / PKT / 15e3).clamp(1.0, 255.0);
        (w as f64 / MIX.max(12.0 / self.rho.max(1e-3))).round().clamp(1.0, most) as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wwg_base::Rng;

    /// 一条每秒发 pps 个包的线路。
    struct Line {
        c: Control,
        rng: Rng,
        t: f64,
        pps: f64,
        turns: u32, // 开关了几次
    }
    impl Line {
        fn new(pps: f64, seed: u64) -> Line {
            Line { c: Control::default(), rng: Rng(seed), t: 0.0, pps, turns: 0 }
        }
        /// 丢包率 p、平均连丢 run 个，过 secs 秒。返回其间开启的时间。
        fn run(&mut self, secs: f64, p: f64, run: f64) -> f64 {
            let (end, dt, mut on, mut bad, mut due) = (self.t + secs, 0.0125, 0.0, false, 0.0);
            while self.t < end {
                self.t += dt;
                due += self.pps * dt;
                let (mut sent, mut lost, mut runs) = (0.0, 0.0, 0.0);
                while due >= 1.0 {
                    let was = bad;
                    bad = self.rng.unit() < if bad { 1.0 - 1.0 / run } else { p / run / (1.0 - p) };
                    (due, sent, lost) = (due - 1.0, sent + 1.0, lost + bad as u8 as f64);
                    runs += (bad && !was) as u8 as f64;
                }
                let was = self.c.on;
                let rate = self.pps * PKT;
                self.c.update(&Input {
                    t: self.t,
                    dt,
                    srtt: 0.05,
                    paths: 1,
                    capacity: 1.2 * rate,
                    p0: p,
                    kappa: 2.0 * run - 1.0,
                    sent,
                    lost,
                    runs,
                    used: rate,
                    allowed: true,
                    ..Default::default()
                });
                on += dt * self.c.on as u8 as f64;
                self.turns += (was != self.c.on) as u32;
            }
            on
        }
    }

    /// 线路恢复之后几秒到十几秒就关，流量小也一样。
    #[test]
    fn stops_soon_after_loss_ends() {
        for (pps, most) in [(430.0, 20.0), (4300.0, 6.0), (85e3, 6.0)] {
            for seed in 0..5 {
                let mut l = Line::new(pps, seed);
                l.run(2.0, 0.0, 1.0);
                l.run(0.5, 0.6, 2.5);
                assert!(l.c.on, "{pps} {seed}");
                let on = l.run(300.0, 0.0, 1.0);
                assert!(on >= HOLD.0 - 0.1 && on < most && l.turns == 2, "{pps} {seed}：{on} 秒后关闭，开关 {} 次", l.turns);
            }
        }
    }

    /// 一直有丢包时不关，成串的也不关。
    #[test]
    fn stays_on_while_loss_lasts() {
        for (pps, p, run) in [(430.0, 0.005, 1.0), (4300.0, 0.003, 1.0), (4300.0, 0.01, 5.0), (43e3, 0.003, 5.0)] {
            for seed in 0..5 {
                let mut l = Line::new(pps, seed);
                l.run(60.0, p, run);
                let on = l.run(300.0, p, run);
                assert!(on > 299.0, "{pps} {p} {run} {seed}：开启 {on} 秒");
            }
        }
    }

    /// 丢包率不到 0.2% 时不开。
    #[test]
    fn stays_off_when_loss_is_rare() {
        for seed in 0..5 {
            let on = Line::new(4300.0, seed).run(600.0, 0.001, 1.0);
            assert!(on == 0.0, "{seed}：开启 {on} 秒");
        }
    }

    /// 每隔 10 秒丢一串：开始时关过几次，之后一直开着。
    #[test]
    fn repeated_bursts_keep_it_on() {
        let mut l = Line::new(4300.0, 1);
        let on: Vec<f64> = (0..30).map(|_| l.run(0.1, 0.3, 1.4) + l.run(9.9, 0.0, 1.0)).collect();
        assert!(l.turns < 10 && on[10..].iter().all(|&x| x > 9.9), "{} {on:?}", l.turns);
    }

    /// 丢包另有原因：刚开启的立即关闭，开启已久的照旧。
    #[test]
    fn forgets_only_recent_loss() {
        for (secs, on) in [(1.0, false), (20.0, true)] {
            let mut l = Line::new(4300.0, 1);
            l.run(secs, 0.05, 1.0);
            assert!(l.c.on);
            l.c.forget();
            assert_eq!(l.c.on, on);
        }
    }
}
