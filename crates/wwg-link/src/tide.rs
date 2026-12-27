//! TIDE 流控：每条承载一个实例。规则见规范第 9 章。
use crate::PKT;
use std::collections::VecDeque;
use wwg_base::Rng;

/// 一轮约一个往返，上探、下探、巡航各占整数轮。
#[derive(Clone, Default, Debug)]
pub struct Round {
    pub tx: (f64, f64), // 第一个和最后一个包的发送时刻
    pub gain: f64,
    phase: u8, // 0 上探，1 下探，2 巡航，3 启动
    pub start: f64,
    pub idle: f64,
    pub sent: u64,
    pub acked: u64,
    pub lost: u64,
    pub runs: u64, // 丢包分成几串
    pub bytes: f64,
    pub first: f64,
    pub last: f64,
    pub qsum: f64,
    closed: bool,
}

#[repr(C)] // 逐条检查时要读的放在最前面，落在同一条缓存行
#[derive(Debug)]
pub struct Tide {
    pub b: f64,    // 估计带宽，字节每秒
    round_at: f64, // 本轮开始的时刻
    pub startup: bool,
    pub many: bool, // 有 4 条以上承载
    pub p0: f64,
    pub kappa: f64,
    pub crowded: bool, // 最近一轮在启动或拥塞，其丢包不代表链路
    clear: bool,       // 最近一轮链路上没有排队
    best: f64,
    flat: u32,
    phase: u8,
    left: u32,
    qtop: f64,
    bw: VecDeque<f64>,
    pub pd: VecDeque<(f64, f64)>, // 有效下探轮的（丢失数，总数）
    pub runs: f64,
    pub run_lost: f64,
    pub tally: (f64, f64, f64), // 还没有交给 FEC 控制器的：有结论的包数、丢失数、丢失分成几串
    skip: u64,                  // 编号小于它的轮次不计入 tally
    rounds: VecDeque<Round>,    // 至少有当前这一轮
    base_round: u64,
    rng: Rng,
}

/// 还不知道带宽时的起点：32 个包每 100 毫秒。
pub const START: f64 = 32.0 * PKT / 0.1;

impl Tide {
    pub fn new(t: f64, seed: u64) -> Self {
        let first = Round { gain: 3.0, phase: 3, first: f64::MAX, start: t, ..Default::default() };
        Tide {
            b: START,
            round_at: t,
            startup: true,
            many: false,
            p0: 0.0,
            kappa: 1.0,
            crowded: true,
            clear: true,
            best: 0.0,
            flat: 0,
            phase: 0,
            left: 0,
            qtop: 0.0,
            bw: VecDeque::new(),
            pd: VecDeque::new(),
            runs: 0.0,
            run_lost: 0.0,
            tally: (0.0, 0.0, 0.0),
            skip: 0,
            rounds: VecDeque::from([first]),
            base_round: 0,
            rng: Rng(seed),
        }
    }
    /// 已经知道大概能跑多快：直接从巡航开始，不经过启动阶段。只能紧接着 new 或 renew 调用。
    pub fn resume(&mut self, b: f64) {
        self.b = b.max(4.0 * PKT / 0.1);
        self.bw.push_back(self.b);
        self.startup = false;
        let r = &mut self.rounds[0];
        (r.gain, r.phase) = (1.0, 2);
    }
    /// 从头探测，返回原来的状态。轮次编号接着用：停用前发出的包还没有结论，记录里是旧编号，
    /// 编号从 0 重来的话，它们的确认会记到别的轮次上，甚至越界。
    pub fn renew(&mut self, t: f64) -> Tide {
        let base_round = self.round_id() + 1;
        let seed = self.rng.next();
        std::mem::replace(self, Tide { base_round, many: self.many, ..Tide::new(t, seed) })
    }
    /// 沿用此前测得的随机丢包率。重新学的话，头几轮会把它当成拥塞而降速。
    pub fn recall(&mut self, was: &Tide) {
        (self.p0, self.kappa, self.runs, self.run_lost) = (was.p0, was.kappa, was.runs, was.run_lost);
        self.pd.clone_from(&was.pd);
    }
    /// 到目前为止发出的包丢失另有原因，不代表线路，不再告诉 FEC 控制器。
    pub fn disown(&mut self) {
        (self.tally, self.skip) = ((0.0, 0.0, 0.0), self.round_id() + 1);
    }
    /// 启动途中测出了上限：立即转入排空，不再加速。
    pub fn crest(&mut self, rate: f64) {
        self.b = self.b.max(rate / (1.0 - self.p0));
        self.bw.push_back(self.b);
        (self.startup, self.phase, self.left) = (false, 0, 0);
        self.current().gain = 0.75;
    }
    pub fn current(&mut self) -> &mut Round {
        self.rounds.back_mut().unwrap()
    }
    /// 编号对应的一轮；已经结算的返回 None。
    pub fn round(&mut self, id: u64) -> Option<&mut Round> {
        self.rounds.get_mut(id.checked_sub(self.base_round)? as usize)
    }
    pub fn gain(&self) -> f64 {
        self.rounds.back().map_or(1.0, |r| r.gain)
    }
    pub fn round_id(&self) -> u64 {
        self.base_round + self.rounds.len() as u64 - 1
    }
    /// 一轮满了就开始下一轮；返回是否换了轮。
    pub fn maybe_new_round(&mut self, t: f64, rtt: f64) -> bool {
        if t - self.round_at < rtt.max(0.02) {
            return false;
        }
        let cur = self.rounds.back_mut().unwrap();
        // 低速时延长一轮，保证样本不少于 16 个包。
        let age = t - cur.start;
        if cur.sent < 16 && age < 1.0 {
            return false;
        }
        cur.closed = true;
        let limited = cur.idle > 0.1 * age;
        let mut r = Round { first: f64::MAX, start: t, ..Default::default() };
        if self.startup {
            (r.gain, r.phase) = (3.0, 3);
        } else if limited && self.clear {
            // 上一轮没有喂满：链路本来就在排空，不需要下探；让突发按上探速率通过。
            (r.gain, r.phase) = (1.25, 0);
        } else {
            if self.left == 0 {
                self.phase = (self.phase + 1) % 3;
                self.left = if self.phase == 2 { 3 + (self.rng.unit() * 5.0) as u32 } else { 1 };
            }
            self.left -= 1;
            r.phase = self.phase;
            r.gain = [1.25, 0.75, 1.0][self.phase as usize];
        }
        self.rounds.push_back(r);
        self.round_at = t;
        true
    }
    /// 结算已经有结论的轮次。
    pub fn settle(&mut self, rtt: f64) {
        while self.rounds.len() > 1 {
            let r = &self.rounds[0];
            if !(r.closed && r.acked + r.lost >= r.sent) {
                break;
            }
            let r = self.rounds.pop_front().unwrap();
            self.base_round += 1;
            let next_start = self.rounds[0].start;
            self.eval(&r, rtt, next_start - r.start);
        }
    }
    fn eval(&mut self, r: &Round, rtt: f64, dur: f64) {
        if r.acked + r.lost < 8 {
            return;
        }
        let n = (r.acked + r.lost) as f64;
        let p = r.lost as f64 / n;
        let mut rate = if r.acked > 4 {
            let span = if self.many { r.tx.1 - r.tx.0 } else { 0.0 };
            (r.bytes - PKT) / (r.last - r.first).max(span).max(0.5 * dur)
        } else {
            0.0
        };
        let q = r.qsum / r.acked.max(1) as f64;
        let limited = r.idle > 0.1 * dur;
        let target = (0.15 * rtt).max(0.005) * (200.0 / (self.b * rtt / PKT)).sqrt().clamp(0.7, 1.0) + 2.0 * PKT / self.b; // 低速时，发完一两个包本身就要很久
        self.clear = q < 0.5 * target;
        self.qtop = (self.qtop * 0.999).max(q);
        let len = if self.runs > 3.0 { (self.run_lost / self.runs).max(1.0) } else { 1.0 };
        let lam = (1.0 - 1.0 / len - self.p0 / ((1.0 - self.p0) * len).max(1e-3)).max(0.0);
        self.kappa = (1.0 + lam) / (1.0 - lam);
        if ((r.phase == 1 || limited) && (q < target || q < 0.6 * self.qtop)) || (r.phase == 3 && q < target / 3.0) {
            // 按包数加权；保留至少 10 轮且至少 2000 个包，避免小样本主导。
            self.pd.push_back((r.lost as f64, n));
            let mut total: f64 = self.pd.iter().map(|x| x.1).sum();
            while self.pd.len() > 10 && total - self.pd[0].1 >= 2000.0 {
                total -= self.pd.pop_front().unwrap().1;
            }
            self.p0 = (self.pd.iter().map(|x| x.0).sum::<f64>() / total).min(0.5);
        }
        let sigma = ((self.p0 * (1.0 - self.p0)).max(1e-4) * self.kappa / n).sqrt();
        let thr = (3.0 * sigma).max(0.02);
        // 只补偿已确认的随机丢包。若按本轮实测丢包补偿，自己挤出来的丢包也会被当成随机丢包，
        // 估计就停在偏高处下不来：10 Mbps 承载上因此长期多发约一成，自丢近 4%。
        rate /= 1.0 - p.min(self.p0 + 0.5 * sigma).min(0.6);
        // 没有喂满的轮次里，丢包不可能由自己的速率造成，只看排队。
        let congested = (p - self.p0 > thr && !limited) || (q > target && r.phase != 0);
        self.crowded = congested || (r.phase == 3 && !limited);
        if !congested {
            // 突发因子只看随机丢包；自己挤出来的成片丢包不算。
            self.runs = self.runs * 0.95 + r.runs as f64;
            self.run_lost = self.run_lost * 0.95 + r.lost as f64;
            if self.base_round > self.skip {
                let (sent, lost, runs) = self.tally;
                self.tally = (sent + n, lost + r.lost as f64, runs + r.runs as f64);
            }
        }
        if r.phase == 3 {
            if rate > self.best * 1.25 {
                self.best = rate;
                self.flat = 0;
            } else if !limited {
                self.flat += 1;
            }
            if self.flat >= 3 || (congested && rate < self.best * 1.1) {
                (self.startup, self.phase, self.left) = (false, 0, 0);
            }
            // 没有喂满时，样本同样只能抬高估计；否则估计会跟着内层流量走低。
            if !limited || rate > self.b {
                self.bw.push_back(rate);
            }
        } else if congested {
            if r.phase != 0 {
                // 没有喂满但排队明显：链路一直在忙，实测速率接近上限，可以较快地往下调。
                let cut = if !limited {
                    rate * 0.9
                } else if q > 2.0 * target {
                    (rate * 0.9).clamp(self.b * 0.5, self.b * 0.9)
                } else {
                    self.b * 0.9
                };
                for y in &mut self.bw {
                    *y = y.min(cut);
                }
                self.bw.push_back(cut);
            } else {
                self.bw.push_back(rate.min(self.b));
            }
        } else if (r.phase != 1 && !limited) || rate > self.b {
            // 应用没有喂满时，样本只能抬高估计，不能压低。
            self.bw.push_back(rate);
        }
        while self.bw.len() > 10 {
            self.bw.pop_front();
        }
        // 上探几乎全部兑现：带宽还有很大余量，回到启动阶段。只兑现一部分：立即再探一次。
        if r.phase == 0 && !congested && q < target && rate > 1.2 * self.b {
            (self.startup, self.best, self.flat) = (true, rate, 0);
        } else if r.phase == 0 && !congested && q < target && rate > 1.1 * self.b {
            (self.phase, self.left) = (2, 0);
        }
        // 承载多时，启动之后取第二大的样本：接收端偶尔卡顿会让确认挤在一起，单个样本可能高出一半，
        // 几百条里总有几条中招。只有一两条时不能这样取，否则估计长期偏低，跑不到标称速率。
        let mut top = (0.0, 0.0);
        for &x in &self.bw {
            top = if x > top.0 { (x, top.0) } else { (top.0, f64::max(top.1, x)) };
        }
        let m = if self.startup || !self.many || self.bw.len() < 4 { top.0 } else { top.1 };
        if m > 0.0 {
            self.b = m.max(4.0 * PKT / rtt);
        }
    }
}
