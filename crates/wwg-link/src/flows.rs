//! 隧道入口的按流排队：每条流各自排队、各自控制排队时间，轮流发送；刚开始或很稀疏的流优先。
//! 做法与 FQ-CoDel（RFC 8290）相同，差别只在丢包节奏：内层的往返很长，丢一次后要等它作出反应。
use crate::inner::{ip, tcp_at};
use std::collections::VecDeque;
use wwg_base::Buf;

/// 按散列分到这么多格，每格一条流。流的状态用到时才建立，空闲的链路不占内存。
const SLOTS: usize = 1024;
const EMPTY: u16 = u16::MAX;
/// 流停了这么久，状态就可以丢掉。
const STALE: f64 = 60.0;

/// 每次出队时的控制参数，时间单位为秒。
pub struct Codel {
    pub target: f64,   // 排队目标
    pub loose: f64,    // 对不理会丢包的流（例如 BBR）放宽后的目标；0 为不放宽
    pub late: f64,     // 超过它的包直接丢弃
    pub interval: f64, // 持续超标多久才开始丢
    pub srtt: f64,
    pub quantum: usize, // 每条流一次最多连续发出的字节数
    pub pause: bool,    // 启动阶段还不知道真实带宽，不丢包
    pub goal: f64,      // 靠调小接收窗口把常驻排队压到多少；0 为不调
}

/// 一条 TCP 连接的窗口控制。发送方在途的数据超过链路所需时，多出来的都排在入口；
/// 把对端确认包里的接收窗口调小，发送方就不会多放，不必丢包。对不理会丢包的 BBR 同样有效。
/// 每丢一个包，接收端的程序都要多等一个往返才能接着读，看上去就是停一下、再冲一下。
#[derive(Debug)]
struct Tcp {
    key: u64,
    scale: u8,  // 对端的窗口放大位数；没看到握手时为 NONE，不调
    next: u32,  // 已进入隧道的最大序号
    edge: u32,  // 已告诉发送方的窗口右沿，只能前进不能后退
    held: f64,  // 本周期内最多的在途字节数，含入口排队；确认成批到达时瞬时值会偏低，不能用
    win: f64,   // 允许的在途字节数；无穷大为不限
    low: f64,   // 本周期内最短的排队时间，即常驻排队
    out: usize, // 本周期发出的字节数
    mark: f64,
    peak: [f64; 2], // 前一段和当前这段时间的最高送出速率，每段 8 个周期
    turn: u8,
    goal: f64,  // 实际采用的排队目标；队列空过就加大，之后慢慢减回
    fits: bool, // 窗口还能再调小；链路太慢时调到最小仍在排队，就要靠丢包
}

const NONE: u8 = 255;
/// 窗口至少留这么多字节，再小就不够对端成批确认。
const LEAST: f64 = 64e3;

impl Default for Tcp {
    fn default() -> Self {
        Tcp {
            key: 0,
            scale: NONE,
            next: 0,
            edge: 0,
            held: 0.0,
            win: f64::INFINITY,
            low: f64::INFINITY,
            out: 0,
            mark: 0.0,
            peak: [0.0; 2],
            turn: 0,
            goal: 0.0,
            fits: true,
        }
    }
}

impl Tcp {
    /// 靠窗口就能压住排队，不必丢包。
    fn leads(&self, c: &Codel) -> bool {
        self.scale != NONE && self.fits && c.goal > 0.0
    }
    /// 每个往返看一次常驻排队：高于目标就按多出的量收窄，低于目标就放宽。
    fn step(&mut self, t: f64, wait: f64, len: usize, c: &Codel) {
        if t - self.mark > 1.0 {
            // 停顿过，重新开始
            (self.mark, self.out, self.low, self.win, self.held, self.peak) = (t, 0, f64::INFINITY, f64::INFINITY, 0.0, [0.0; 2]);
        }
        self.low = self.low.min(wait);
        self.out += len;
        let dt = t - self.mark;
        if dt < c.srtt + wait {
            return;
        }
        let (rate, low, held) = (self.out as f64 / dt, self.low, self.held);
        (self.mark, self.out, self.low, self.held) = (t, 0, f64::INFINITY, 0.0);
        self.turn += 1;
        if self.turn >= 8 {
            (self.turn, self.peak) = (0, [self.peak[1], 0.0]);
        }
        self.peak[1] = self.peak[1].max(rate);
        let peak = self.peak[0].max(self.peak[1]);
        if self.scale == NONE || c.goal <= 0.0 || c.pause {
            return;
        }
        self.goal = (self.goal * 0.97).max(c.goal);
        if low > self.goal {
            // 下限按近期最高速率算：隧道短暂变慢时若跟着收窄，恢复后就填不满。
            self.win = (self.win.min(held) - 0.5 * (low - self.goal) * rate).max(peak * (c.srtt + self.goal)).max(LEAST);
            self.fits = self.win > LEAST;
        } else if self.win.is_finite() {
            self.fits = true;
            self.win += 0.5 * (self.goal - low) * peak;
            if low < 0.1 * self.goal {
                // 队列空过，隧道在等数据：确认包成批到达的间隔比留的排队还长。
                self.goal = (self.goal * 1.5).min(0.8 * c.srtt);
                self.win += self.goal * peak;
            }
            if self.win > 2.0 * held + 1e6 {
                self.win = f64::INFINITY;
            }
        }
    }
}

struct Head {
    seq: u32,
    ack: u32,
    flags: u8,
    data: usize,
    window: u32,
    scale: Option<u8>,
}

/// 读 TCP 头；at 是它在包里的位置。
fn head(p: &[u8]) -> Option<Head> {
    let at = tcp_at(p)?;
    let h = &p[at..];
    let hl = (h[12] >> 4) as usize * 4;
    let mut opt = h.get(20..hl)?;
    let flags = h[13];
    let mut scale = None;
    while flags & 2 != 0 && !opt.is_empty() {
        let n = match opt[0] {
            0 => break,
            1 => 1,
            _ => *opt.get(1)? as usize,
        };
        if opt[0] == 3 && n == 3 {
            scale = opt.get(2).map(|&x| x.min(14));
        }
        opt = opt.get(n.max(1)..)?;
    }
    let word = |i: usize| u32::from_be_bytes([h[i], h[i + 1], h[i + 2], h[i + 3]]);
    Some(Head { seq: word(4), ack: word(8), flags, data: h.len() - hl, window: u16::from_be_bytes([h[14], h[15]]) as u32, scale })
}

#[derive(Clone, Copy, PartialEq, Default, Debug)]
enum Turn {
    #[default]
    Out, // 没有包，不在轮转中
    New, // 刚从空变为非空，优先
    Old,
}

#[derive(Default, Debug)]
struct Flow {
    cell: u16, // 所在的格
    q: VecDeque<(f64, Buf)>,
    bytes: usize,
    credit: isize,
    turn: Turn,
    above: f64,
    drops: u32,
    run: u32,   // 排队超标期间连续几次丢包没有效果
    stood: f64, // 上次丢包时的排队时长
    react: f64, // 最早能看到内层对上次丢包作出反应的时刻
    loose: f64, // 此前认为它不理会丢包
    last: f64,
    tcp: Tcp,
}

#[derive(Debug)]
pub struct Flows {
    seed: u64,
    map: Vec<u16>, // 格 -> flows 的下标；没有流时是空表
    flows: Vec<Flow>,
    free: Vec<u16>,
    new: VecDeque<u16>,
    old: VecDeque<u16>,
    quantum: usize,
    pub bytes: usize,
    pub count: usize,
    pub dropped: u64,
}

impl Flows {
    pub fn new(seed: u64) -> Self {
        Flows {
            seed: seed | 1,
            map: vec![],
            flows: vec![],
            free: vec![],
            new: VecDeque::new(),
            old: VecDeque::new(),
            quantum: 1500,
            bytes: 0,
            count: 0,
            dropped: 0,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// 找到散列对应的流，没有就建立。
    fn flow(&mut self, key: u64) -> usize {
        if self.map.is_empty() {
            self.map = vec![EMPTY; SLOTS];
        }
        let cell = (key >> 54) as usize;
        if self.map[cell] == EMPTY {
            let f = Flow { cell: cell as u16, stood: f64::MAX, last: f64::NAN, ..Default::default() };
            self.map[cell] = match self.free.pop() {
                Some(i) => {
                    self.flows[i as usize] = f;
                    i
                }
                None => {
                    self.flows.push(f);
                    self.flows.len() as u16 - 1
                }
            };
        }
        self.map[cell] as usize
    }

    /// 丢掉停了很久的流；全部停了就把表也还掉。隔几秒调用一次即可。
    pub fn sweep(&mut self, t: f64) {
        for i in 0..self.flows.len() {
            let f = &mut self.flows[i];
            if f.last.is_nan() {
                f.last = t; // 只看过、还没有发过包
            }
            if f.cell != EMPTY && f.turn == Turn::Out && t - f.last > STALE {
                self.map[f.cell as usize] = EMPTY;
                *f = Flow { cell: EMPTY, ..Default::default() };
                self.free.push(i as u16);
            }
        }
        if self.free.len() == self.flows.len() {
            (self.map, self.flows, self.free) = (vec![], vec![], vec![]);
            (self.new, self.old) = (VecDeque::new(), VecDeque::new());
        }
    }

    /// 按协议、地址和端口归类；分片只有第一片带端口，因此分片一律只看地址。种子随机，外人无法刻意让流撞在一起。
    /// back 为 true 时把来去方向对调，用来从回程的包找到去程的流。
    fn key(&self, p: &[u8], back: bool) -> u64 {
        let p = ip(p);
        if p.len() < 20 {
            return 0;
        }
        let (proto, at, n, l4) = match p[0] >> 4 {
            4 => {
                let whole = p[6] & 0x3f == 0 && p[7] == 0;
                (p[9], 12, 4, if whole { (p[0] & 15) as usize * 4 } else { usize::MAX })
            }
            6 if p.len() >= 40 => (p[6], 8, 16, 40),
            _ => return 0,
        };
        let mut h = self.seed ^ proto as u64;
        let mut mix = |b: &[u8]| {
            for c in b.chunks(2) {
                h = (h ^ u16::from_le_bytes([c[0], c[1]]) as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
                h ^= h >> 32;
            }
        };
        let (a, b) = p[at..at + 2 * n].split_at(n);
        let (a, b) = if back { (b, a) } else { (a, b) };
        mix(a);
        mix(b);
        if matches!(proto, 6 | 17)
            && let Some(x) = l4.checked_add(4).and_then(|end| p.get(l4..end))
        {
            let (a, b) = if back { (&x[2..], &x[..2]) } else { (&x[..2], &x[2..]) };
            mix(a);
            mix(b);
        }
        h.wrapping_mul(self.seed)
    }

    /// 登记一个即将进入隧道的包（可以是还没切开的大包），返回它所属的队列。
    pub fn slot(&mut self, p: &[u8]) -> usize {
        let key = self.key(p, false);
        let i = self.flow(key);
        if let Some(h) = head(ip(p)) {
            let k = &mut self.flows[i].tcp;
            let end = h.seq.wrapping_add(h.data as u32 + (h.flags & 3 != 0) as u32);
            if k.key != key || h.flags & 0x12 == 2 {
                *k = Tcp { key, next: end, ..Default::default() };
            }
            if h.flags & 0x12 == 0x12 && h.scale.is_none() {
                k.scale = if k.scale == NONE { NONE } else { 0 }; // 己方不支持放大，双方都不放大
            }
            if h.flags & 0x12 == 0x12 {
                k.edge = end;
            }
            if end.wrapping_sub(k.next) as i32 > 0 {
                k.next = end;
            }
        }
        i
    }

    /// 看一个从隧道收到、即将交给本机的包；需要调小接收窗口时返回新的窗口字段。
    pub fn reply(&mut self, p: &[u8]) -> Option<u16> {
        let h = head(ip(p))?;
        let key = self.key(p, true);
        // 只有握手包才为它建立状态：没看到握手的连接不调，也不必占内存。
        let syn = h.flags & 2 != 0;
        let i = if syn { self.flow(key) } else { *self.map.get((key >> 54) as usize).filter(|&&i| i != EMPTY)? as usize };
        let k = &mut self.flows[i].tcp;
        if syn {
            if k.key != key {
                *k = Tcp { key, ..Default::default() };
            }
            k.scale = h.scale.unwrap_or(0);
            k.edge = h.ack.wrapping_add(h.window);
            return None;
        }
        if k.key != key || k.scale == NONE || h.flags & 0x10 == 0 {
            return None;
        }
        k.held = k.held.max(k.next.wrapping_sub(h.ack) as i32 as f64);
        let full = h.window << k.scale;
        // 右沿不能后退：已经允许发送方发的，不能收回。
        let least = (k.edge.wrapping_sub(h.ack) as i32).max(0) as u32;
        let want = (k.win.min(1e9) as u32).max(least).min(full);
        let field = if want < full { (want >> k.scale).max(1) } else { h.window };
        let edge = h.ack.wrapping_add(field << k.scale);
        if edge.wrapping_sub(k.edge) as i32 > 0 {
            k.edge = edge;
        }
        (field != h.window).then_some(field as u16)
    }

    /// 从 since 到现在隧道中断，一个包也发不出去。这段时间不算排队，否则恢复时会成片丢包。
    pub fn forgive(&mut self, since: f64, t: f64) {
        for f in &mut self.flows {
            for (at, _) in &mut f.q {
                *at = (*at + t - since).min(t);
            }
            (f.above, f.drops, f.run, f.stood, f.react) = (0.0, 0, 0, f64::MAX, 0.0);
        }
    }

    /// 总量超过 limit 时，只丢占用超过平均份额的流的包，不连累小流。
    pub fn push(&mut self, slot: usize, t: f64, pkt: Buf, limit: f64) {
        let (len, busy) = (pkt.len(), self.new.len() + self.old.len());
        let f = &mut self.flows[slot];
        if self.bytes as f64 > limit && f.bytes * busy.max(1) >= self.bytes {
            self.dropped += 1;
            return;
        }
        f.bytes += len;
        f.q.push_back((t, pkt));
        self.bytes += len;
        self.count += 1;
        if f.turn == Turn::Out {
            // 刚进来的流先得一份额度，用完才排到后面。
            (f.turn, f.credit) = (Turn::New, self.quantum as isize);
            self.new.push_back(slot as u16);
        }
    }

    /// 取下一个该发的包，以及它排了多久。
    pub fn pop(&mut self, t: f64, c: &Codel) -> Option<(f64, Buf)> {
        self.quantum = c.quantum;
        loop {
            let fresh = !self.new.is_empty();
            let i = *if fresh { self.new.front() } else { self.old.front() }?;
            let f = &mut self.flows[i as usize];
            if f.credit <= 0 {
                f.credit += c.quantum as isize;
                self.rotate(fresh);
                continue;
            }
            let (bytes, n) = (f.bytes, f.q.len());
            let got = f.take(t, c, &mut self.dropped);
            self.bytes -= bytes - f.bytes;
            self.count -= n - f.q.len();
            match got {
                Some((at, pkt)) => {
                    f.credit -= pkt.len() as isize;
                    f.tcp.step(t, t - at, pkt.len(), c);
                    return Some((t - at, pkt));
                }
                // 新流发完后先到末尾排一轮再离开，否则断续发包的流会一直享受优先。
                None if fresh && !self.old.is_empty() => self.rotate(true),
                None => {
                    f.turn = Turn::Out;
                    if fresh {
                        self.new.pop_front()
                    } else {
                        self.old.pop_front()
                    };
                }
            }
        }
    }

    fn rotate(&mut self, fresh: bool) {
        let i = if fresh { self.new.pop_front() } else { self.old.pop_front() }.unwrap();
        self.flows[i as usize].turn = Turn::Old;
        self.old.push_back(i);
    }
}

impl Flow {
    /// 带 CoDel 的出队：排队持续超过目标一个往返后才丢一个包，间隔逐次缩短。
    fn take(&mut self, t: f64, c: &Codel, dropped: &mut u64) -> Option<(f64, Buf)> {
        // 空闲过一阵，说明上一批流已经结束，对它的判断不能用在新的流上。
        if self.last.is_nan() || t - self.last > 0.2 {
            self.loose = 0.0;
        }
        // 能靠窗口压住的，不丢包。BBR 不理会零星丢包，只会一直排约一个往返；对它丢包只增加重传，不降低延迟。
        let target = if (t < self.loose || self.tcp.leads(c)) && c.loose > 0.0 { c.loose } else { c.target };
        loop {
            let (at, pkt) = self.q.pop_front()?;
            self.last = t;
            self.bytes -= pkt.len();
            let wait = t - at;
            if wait < target || self.bytes < 8 * 1500 || c.pause {
                (self.above, self.drops, self.run) = (0.0, 0, 0);
                (self.stood, self.react) = (f64::MAX, 0.0);
                return Some((at, pkt));
            }
            if self.above == 0.0 {
                self.above = t + c.interval;
            }
            if t < self.above {
                return Some((at, pkt));
            }
            *dropped += 1;
            // 停留超过硬上限的包已经没有价值，直接丢掉，延迟不会再涨。
            if wait > c.late {
                continue;
            }
            // 内层的往返 = 隧道往返 + 在这里排队的时间，它要过一到两个往返才会对丢包作出反应，
            // 因此两次丢包至少相隔两个往返；只有排队超过一个往返时才逐步加快。
            let inner = c.interval + wait;
            self.drops = if wait > c.srtt { self.drops + 1 } else { 1 };
            self.above = t + 2.0 * inner / (self.drops as f64).sqrt();
            // 丢包两个往返后再看排队有没有变短：CUBIC 会降三成，明显变短；BBR 不变。
            // 连续两次没有变短，说明内层不对丢包降速，10 秒内放宽目标。
            if t >= self.react {
                self.run = if wait > 0.85 * self.stood { self.run + 1 } else { 0 };
                (self.stood, self.react) = (wait, t + 2.0 * inner);
            }
            if self.run >= 2 && c.loose > 0.0 {
                self.loose = t + 10.0;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const C: Codel = Codel { target: 0.02, loose: 0.1, late: 0.25, interval: 0.05, srtt: 0.05, quantum: 3000, pause: false, goal: 0.0 };

    fn pkt(port: u16, len: usize) -> Buf {
        let mut p = vec![0u8; len];
        p[0] = 0x45;
        p[9] = 17;
        p[12..20].copy_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2]);
        p[20..22].copy_from_slice(&port.to_be_bytes());
        let mut b = Buf::new();
        b.extend_from_slice(&p);
        b
    }
    fn port(b: &Buf) -> u16 {
        u16::from_be_bytes([b[20], b[21]])
    }
    fn push(f: &mut Flows, p: u16, len: usize, t: f64) {
        let b = pkt(p, len);
        let s = f.slot(&b);
        f.push(s, t, b, 1e9);
    }

    #[test]
    fn sparse_first_and_fair() {
        let mut f = Flows::new(7);
        for _ in 0..100 {
            push(&mut f, 1, 1400, 0.0);
            push(&mut f, 2, 700, 0.0);
        }
        for _ in 0..20 {
            f.pop(0.001, &C);
        }
        // 后到的小包立刻发出，不等前面积压的大流
        push(&mut f, 3, 100, 0.002);
        assert_eq!(port(&f.pop(0.002, &C).unwrap().1), 3);
        // 两条大流按字节平分，与包长无关
        let mut sum = [0usize; 4];
        for _ in 0..60 {
            let b = f.pop(0.003, &C).unwrap().1;
            sum[port(&b) as usize] += b.len();
        }
        assert!(sum[1].abs_diff(sum[2]) <= 6000, "{sum:?}");
        // 同一条流保持先后，计数最终归零
        while f.pop(0.004, &C).is_some() {}
        assert!(f.is_empty() && f.bytes == 0 && f.new.is_empty() && f.old.is_empty() && f.dropped == 0);
    }

    #[test]
    fn overflow_spares_small_flow() {
        let mut f = Flows::new(9);
        for i in 0..200 {
            for p in [1, 2] {
                if p == 1 || i % 50 == 0 {
                    let b = pkt(p, 1000);
                    let s = f.slot(&b);
                    f.push(s, 0.0, b, 50_000.0);
                }
            }
        }
        let mut n = [0; 3];
        while let Some((_, b)) = f.pop(0.001, &C) {
            n[port(&b) as usize] += 1;
        }
        assert_eq!(n[2], 4);
        assert!(n[1] < 60 && f.dropped > 100);
    }

    #[test]
    fn fragments_and_seed() {
        let mut f = Flows::new(3);
        let mut a = pkt(1, 100);
        let mut b = pkt(2, 100);
        let (x, y) = (f.slot(&a), f.slot(&b));
        assert_ne!(x, y);
        a[6] = 0x20; // 第一片，后面还有
        b[7] = 5; // 后面的片，端口位置其实是数据
        let (x, y) = (f.slot(&a), f.slot(&b));
        assert_eq!(x, y);
        assert!((0..2000u16).all(|p| f.slot(&pkt(p, 60)) < SLOTS));
        // 停久了归还全部状态，之后还能照常使用
        f.sweep(0.0);
        f.sweep(100.0);
        assert!(f.map.is_empty() && f.flows.capacity() == 0);
        push(&mut f, 1, 100, 101.0);
        f.sweep(300.0);
        assert_eq!(f.pop(300.0, &C).unwrap().1.len(), 100);
    }

    /// 同一个 TCP 包放进 IPv6。
    fn six(p: Vec<u8>) -> Vec<u8> {
        let mut q = vec![0u8; 40];
        (q[0], q[6]) = (0x60, 6);
        q[4..6].copy_from_slice(&((p.len() - 20) as u16).to_be_bytes());
        (q[23], q[39]) = (p[15], p[19]);
        q.extend_from_slice(&p[20..]);
        q
    }

    fn tcp(back: bool, seq: u32, ack: u32, flags: u8, window: u16, data: usize) -> Vec<u8> {
        let syn = flags & 2 != 0;
        let hl = if syn { 24 } else { 20 };
        let mut p = vec![0u8; 20 + hl + data];
        (p[0], p[9]) = (0x45, 6);
        let (a, b, x, y) = if back { (2, 1, 80u16, 5000u16) } else { (1, 2, 5000, 80) };
        p[12..20].copy_from_slice(&[10, 0, 0, a, 10, 0, 0, b]);
        p[20..22].copy_from_slice(&x.to_be_bytes());
        p[22..24].copy_from_slice(&y.to_be_bytes());
        p[24..28].copy_from_slice(&seq.to_be_bytes());
        p[28..32].copy_from_slice(&ack.to_be_bytes());
        (p[32], p[33]) = ((hl as u8 / 4) << 4, flags);
        p[34..36].copy_from_slice(&window.to_be_bytes());
        if syn {
            p[40..44].copy_from_slice(&[1, 3, 3, 7]);
        }
        p
    }

    #[test]
    fn window_shrinks_without_moving_edge_back() {
        window(|p| p);
        window(six);
    }
    fn window(wrap: fn(Vec<u8>) -> Vec<u8>) {
        let tcp = |back, seq, ack, flags, window, data| wrap(tcp(back, seq, ack, flags, window, data));
        let mut f = Flows::new(5);
        // 序号跨过 2^32，检查回绕
        let s0 = u32::MAX - 1000;
        let i = f.slot(&tcp(false, s0, 0, 2, 1000, 0));
        assert!(f.reply(&tcp(true, 0, s0.wrapping_add(1), 0x12, 1000, 0)).is_none());
        let una = s0.wrapping_add(1);
        assert_eq!(f.slot(&tcp(false, una, 1, 0x10, 1000, 1_000_000)), i);
        assert_eq!(f.reply(&tcp(true, 1, una, 0x10, 10_000, 0)), None);
        assert_eq!(f.flows[i].tcp.held, 1_000_000.0);
        f.flows[i].tcp.win = 500_000.0;
        // 已允许到 1,280,000，所以窗口先随确认前进而缩小，右沿不动
        let w = f.reply(&tcp(true, 1, una.wrapping_add(300_000), 0x10, 10_000, 0)).unwrap() as u32 * 128;
        assert!(980_000 - w < 128, "{w}");
        // 右沿追上之后才按新的上限给
        let w = f.reply(&tcp(true, 1, una.wrapping_add(900_000), 0x10, 10_000, 0)).unwrap() as u32 * 128;
        assert!(500_000 - w < 128, "{w}");
        // 别的连接、没看到握手的连接都不动
        f.flows[i].tcp.key ^= 1;
        assert_eq!(f.reply(&tcp(true, 1, una, 0x10, 10_000, 0)), None);
    }

    /// 一条固定窗口、不理会丢包的连接，经过这么快（字节每秒）的链路 5 秒。返回丢包数、最后一秒的最长排队和利用率。
    fn stiff(rate: f64, cwnd: u32) -> (u64, f64, f64) {
        let c = Codel { target: 0.0225, loose: 0.125, goal: 0.005, ..C };
        let mut f = Flows::new(5);
        f.slot(&tcp(false, 0, 0, 2, 1000, 0));
        f.reply(&tcp(true, 0, 1, 0x12, 60_000, 0));
        let (mut next, mut una, mut edge, mut credit) = (1u32, 1u32, 60_000 << 7, 0.0);
        let (mut acks, mut worst, mut sent) = (VecDeque::new(), 0.0f64, 0.0);
        for ms in 0..5000 {
            let t = ms as f64 * 1e-3;
            while next - una + 1400 <= cwnd && next + 1400 <= edge {
                let p = tcp(false, next, 1, 0x10, 1000, 1400);
                let (slot, mut b) = (f.slot(&p), Buf::new());
                b.extend_from_slice(&p);
                f.push(slot, t, b, f64::MAX);
                next += 1400;
            }
            credit = (credit + rate * 1e-3).min(rate * 1e-3 + 1500.0);
            while credit > 0.0
                && let Some((wait, b)) = f.pop(t, &c)
            {
                credit -= b.len() as f64;
                acks.push_back((t + c.srtt, head(&b).unwrap().seq + 1400));
                if ms >= 4000 {
                    (worst, sent) = (worst.max(wait), sent + b.len() as f64);
                }
            }
            while let Some((_, ack)) = acks.pop_front_if(|x| x.0 <= t) {
                una = ack;
                let w = f.reply(&tcp(true, 1, ack, 0x10, 60_000, 0)).unwrap_or(60_000) as u32;
                edge = edge.max(ack + (w << 7));
            }
        }
        (f.dropped, worst, sent / rate)
    }

    #[test]
    fn window_replaces_drops_unless_link_is_slow() {
        // 100 Mbps，内层放了三倍的量：不丢包，只靠窗口把排队压下来，链路仍然用满。
        let (dropped, wait, used) = stiff(12.5e6, 1_900_000);
        println!("快：丢 {dropped}，排队 {wait:.3}，利用率 {used:.2}");
        assert!(dropped == 0 && wait < 0.02 && used > 0.97);
        // 1 Mbps：最小的窗口也要排半秒，改用丢包。
        let (dropped, _, used) = stiff(125e3, 200_000);
        println!("慢：丢 {dropped}，利用率 {used:.2}");
        assert!(dropped > 5 && used > 0.97);
    }
}
