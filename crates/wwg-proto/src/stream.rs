//! 会话内的可靠字节流，承载控制消息。每条消息为“长度 u32 + 内容”。
//!
//! 与 `Link` 同生同灭，换钥不影响它；对端重启后双方都从头开始，未送达的消息由上层重发。
//! 用法：收到 STREAM、STREAM_ACK 后调用 `on_data`、`on_ack`，用 `recv` 取出完整的消息，每轮最后调用一次 `poll`。
//! 没有未确认的数据时，不占堆内存，也不需要定时器。
use crate::wire::{ACK_RANGES, Control, ROOM, STREAM_LEN};
use std::collections::{BTreeMap, VecDeque};
use wwg_base::Buf;

/// 单条消息的最大长度。
pub const MESSAGE: usize = 1 << 20;
/// 接收窗口：乱序缓存加上层还没取走的消息，不超过这么多。
const WINDOW: usize = if wwg_base::SMALL { 64 << 10 } else { 256 << 10 };
/// 对端第一次确认之前，按这么大的窗口发。所有平台的接收窗口都不小于它。
const FIRST: u64 = 64 << 10;
/// 排队和未确认的数据上限。对端一直不收时，`send` 返回 false。
const QUEUE: usize = 4 << 20;
/// 乱序块、在途段的个数上限：每段很小时，管理它们的内存比内容还多。
const PIECES: usize = 1024;
/// 起步时的发送窗口，之后随确认增长。
const START: usize = 16 << 10;
/// 最长的重发间隔，秒：退避和实测时延都不会使它更长。
const SLOWEST: f64 = 10.0;

/// 已发出的一段。各段按偏移首尾相接，全部确认后才移出。
#[derive(Clone, Copy)]
struct Seg {
    len: u16,
    /// 最近一次发出的时刻。
    at: f64,
    /// 重传过。
    again: bool,
    /// 对端已经收到，只是前面还有洞。
    got: bool,
}

pub struct Stream {
    // 发送
    /// 从 una 开始的全部未确认和未发送的内容。
    out: VecDeque<u8>,
    una: u64,
    next: u64,
    flight: VecDeque<Seg>,
    /// 对端允许发到的位置。
    edge: u64,
    cwnd: usize,
    /// 上层给的往返时延，不含本机排队。
    rtt: f64,
    /// 实测的确认时延，含排队。慢链路上只按 rtt 定时会误判为丢失。
    delay: f64,
    /// 对端收到的最靠后的位置。在它之前没有收到的，多半是丢了。
    top: u64,
    /// 对端收到的各段中，最晚的发出时刻。
    seen: f64,
    /// 最近一次有新内容被确认的时刻。
    progress: f64,
    backoff: i32,
    /// 下次超时重发几段。
    burst: usize,
    /// 对端窗口已满时，下一次询问的时刻。
    ask_at: f64,
    /// 换了路，不等超时，立即补发。
    hurry: bool,
    // 接收
    got: u64,
    pieces: BTreeMap<u64, Box<[u8]>>,
    held: usize,
    /// 告诉过对端的窗口右边界，只增不减。
    told: u64,
    ack: bool,
    /// 上次告知的窗口偏小，腾出空间后要主动通知。
    tight: bool,
    head: [u8; 4],
    head_len: usize,
    msg: Vec<u8>,
    ready: VecDeque<Vec<u8>>,
    waiting: usize,
    broken: bool,
}
impl Default for Stream {
    fn default() -> Self {
        Stream {
            out: VecDeque::new(),
            una: 0,
            next: 0,
            flight: VecDeque::new(),
            edge: FIRST,
            cwnd: START,
            rtt: 0.0,
            delay: 0.0,
            top: 0,
            seen: 0.0,
            progress: 0.0,
            backoff: 0,
            burst: 1,
            ask_at: 0.0,
            hurry: false,
            got: 0,
            pieces: BTreeMap::new(),
            held: 0,
            told: FIRST,
            ack: false,
            tight: false,
            head: [0; 4],
            head_len: 0,
            msg: vec![],
            ready: VecDeque::new(),
            waiting: 0,
            broken: false,
        }
    }
}

/// 一条等待上层取走的消息占用的内存。空消息也要计入，否则可以用它耗尽内存。
fn cost(m: &[u8]) -> usize {
    m.len() + 48
}

impl Stream {
    /// 排队一条消息，`poll` 时发出。消息超过 1 MB，或积压太多时返回 false。
    pub fn send(&mut self, msg: &[u8]) -> bool {
        if msg.len() > MESSAGE || self.out.len() + 4 + msg.len() > QUEUE {
            return false;
        }
        self.out.extend((msg.len() as u32).to_be_bytes());
        self.out.extend(msg);
        true
    }
    /// 还没有被对端确认的字节数。
    pub fn pending(&self) -> usize {
        self.out.len()
    }
    /// 对端还没有确认的内容从哪里开始。
    pub fn unacked(&self) -> Option<u64> {
        (!self.out.is_empty()).then_some(self.una)
    }
    /// 中断之后换了一条路：在途的多半都丢了，下次 `poll` 立即补发，不等超时。
    pub fn hurry(&mut self) {
        (self.hurry, self.backoff, self.ask_at) = (true, 0, 0.0);
    }
    /// 取出一条完整的消息。
    pub fn recv(&mut self) -> Option<Vec<u8>> {
        let m = self.ready.pop_front()?;
        self.waiting -= cost(&m);
        if self.ready.is_empty() {
            self.ready = VecDeque::new();
        }
        Some(m)
    }
    /// 对端发来的长度超过 1 MB：实现有误或恶意，之后的内容不再接收，应关闭会话。
    pub fn broken(&self) -> bool {
        self.broken
    }

    /// 收到 STREAM_ACK，各参数取自 `Control::StreamAck`。
    pub fn on_ack(&mut self, now: f64, next: u64, window: u32, held: &[[u8; 8]]) {
        if next < self.una || next > self.next {
            return;
        }
        let edge = next + window as u64;
        if edge > self.edge {
            // 之前的退避是因为对端没有空间，不是链路不通，不能留给接下来的数据。
            (self.edge, self.ask_at, self.backoff) = (edge, 0.0, 0);
        }
        // 区间必须从前往后排列、互不相接，不合规矩的到此为止。
        let mut last = next;
        let mut ranges = held.iter().map_while(|h| {
            let [a, b] = [0, 4].map(|k| u32::from_be_bytes([h[k], h[k + 1], h[k + 2], h[k + 3]]) as u64);
            let (from, to) = (next + a, next + a + b);
            let ok = from > last && to > from && to <= self.next;
            last = to;
            ok.then_some((from, to))
        });
        let (mut range, mut at) = (ranges.next(), self.una);
        // 新确认的段数；是否都只发过一次；其中最近发出的那段的时延。
        // 时延封顶：本机休眠、包在途中滞留很久之后才到的确认，不代表以后也这么慢。
        let (mut fresh, mut clean, mut delay) = (0, true, SLOWEST);
        self.top = self.top.max(next);
        for s in &mut self.flight {
            let end = at + s.len as u64;
            while range.is_some_and(|r| r.1 < end) {
                range = ranges.next();
            }
            if end > next && range.is_none() {
                break;
            }
            if !s.got && (end <= next || range.is_some_and(|r| r.0 <= at)) {
                s.got = true;
                fresh += 1;
                self.top = self.top.max(end);
                delay = delay.min(now - s.at);
                clean &= !s.again;
                self.seen = self.seen.max(s.at);
            }
            at = end;
        }
        if fresh > 0 {
            self.progress = now;
            self.backoff = 0;
            if clean {
                self.delay = if delay > self.delay { delay } else { self.delay + (delay - self.delay) / 8.0 };
                self.burst = 1;
            } else {
                // 重传过的，分不清确认的是哪一次，不能用来测时延。
                // 可能是中断之后全部丢了，所以下次超时加倍多补几段。
                self.burst = (self.burst + fresh).min(64);
            }
        }
        let mut n = (next - self.una) as usize;
        if n == 0 {
            return;
        }
        // 确认来得远比 rtt 慢，说明已经在排队，再加大窗口只会占住慢链路。
        if self.delay < 4.0 * self.rtt + 0.1 {
            self.cwnd = (self.cwnd + n).min(WINDOW);
        }
        self.out.drain(..n);
        self.una = next;
        while let Some(s) = self.flight.front_mut() {
            if s.len as usize > n {
                s.len -= n as u16;
                break;
            }
            n -= s.len as usize;
            self.flight.pop_front();
        }
        // 对端前后说法矛盾时，也要保证第一段会继续重发。
        if let Some(s) = self.flight.front_mut() {
            s.got = false;
        }
        if self.out.is_empty() {
            (self.out, self.flight) = (VecDeque::new(), VecDeque::new());
        }
    }

    /// 收到 STREAM。
    pub fn on_data(&mut self, offset: u64, data: &[u8]) {
        self.ack = true;
        let Some(end) = offset.checked_add(data.len() as u64) else { return };
        if self.broken || end <= self.got || end > self.told {
            return;
        }
        if offset > self.got {
            let old = self.pieces.get(&offset).map_or(0, |p| p.len());
            if data.len() > old && self.held - old + data.len() <= WINDOW && (old > 0 || self.pieces.len() < PIECES) {
                self.held += data.len() - old;
                self.pieces.insert(offset, data.into());
            }
            return;
        }
        self.feed(&data[(self.got - offset) as usize..]);
        while let Some(p) = self.pieces.first_entry().filter(|p| *p.key() <= self.got) {
            let (at, p) = p.remove_entry();
            self.held -= p.len();
            if let Some(rest) = p.get((self.got - at) as usize..) {
                self.feed(rest);
            }
        }
    }

    /// 按序的内容切成消息。
    fn feed(&mut self, mut data: &[u8]) {
        self.got += data.len() as u64;
        while !data.is_empty() && !self.broken {
            if self.head_len < 4 {
                let n = data.len().min(4 - self.head_len);
                self.head[self.head_len..self.head_len + n].copy_from_slice(&data[..n]);
                self.head_len += n;
                data = &data[n..];
                if self.head_len < 4 {
                    return;
                }
            }
            let want = u32::from_be_bytes(self.head) as usize;
            if want > MESSAGE {
                self.broken = true;
                (self.msg, self.pieces, self.held) = (vec![], BTreeMap::new(), 0);
                return;
            }
            // 内存随实际到达的内容成倍增长，不凭声明的长度预留，也不超过它。
            let n = data.len().min(want - self.msg.len());
            if self.msg.capacity() < self.msg.len() + n {
                let cap = (self.msg.capacity() * 2).clamp(self.msg.len() + n, want);
                self.msg.reserve_exact(cap - self.msg.len());
            }
            self.msg.extend_from_slice(&data[..n]);
            data = &data[n..];
            if self.msg.len() == want {
                let m = std::mem::take(&mut self.msg);
                self.waiting += cost(&m);
                self.ready.push_back(m);
                self.head_len = 0;
            }
        }
    }

    /// 发出确认、重传和新数据，每帧不超过 max 字节（路径的内层上限），还没有加随机填充。
    /// rtt 是当前的平滑往返时延。返回下次需要调用的时刻，无穷大表示不需要。
    pub fn poll(&mut self, now: f64, rtt: f64, max: usize, mut out: impl FnMut(Buf)) -> f64 {
        let max = max.clamp(64, ROOM);
        let edge = self.got + WINDOW.saturating_sub(self.waiting) as u64;
        if self.ack || (self.tight && edge >= self.told + WINDOW as u64 / 2) {
            self.told = self.told.max(edge);
            let window = (self.told - self.got) as u32;
            (self.ack, self.tight) = (false, window < WINDOW as u32 / 2);
            let (mut list, mut n) = ([[0; 8]; ACK_RANGES], 0);
            self.ranges(|from, to| {
                let room = n < ACK_RANGES && 14 + 8 * (n + 1) <= max;
                if room {
                    list[n][..4].copy_from_slice(&((from - self.got) as u32).to_be_bytes());
                    list[n][4..].copy_from_slice(&((to - from) as u32).to_be_bytes());
                    n += 1;
                }
                room
            });
            out(Control::StreamAck { next: self.got, window, held: &list[..n] }.encode().unwrap());
        }

        let room = max - STREAM_LEN;
        self.rtt = rtt;
        // 后面的已经收到而它没有，超过这段时间就算丢失；留四分之一给乱序。
        let late = (1.25 * rtt.max(self.delay) + 0.01).min(SLOWEST);
        // 没有这种证据时，也可能只是还在排队：从最近一次有进展算起，并逐次退避。
        let first = self.flight.iter().find(|s| !s.got).map_or(f64::INFINITY, |s| s.at.max(self.progress));
        let mut wake = first + self.wait(late + 0.02);
        let mut burst = 0;
        let hurry = std::mem::take(&mut self.hurry);
        if hurry {
            (burst, wake) = (64, now + self.wait(late + 0.02));
        } else if now >= wake {
            burst = std::mem::replace(&mut self.burst, 1);
            self.backoff = (self.backoff + 1).min(10);
            wake = now + self.wait(late + 0.02);
        }
        let (mut k, mut at) = (0, self.una);
        while k < self.flight.len() {
            let s = self.flight[k];
            let lost = at < self.top && s.at <= self.seen;
            if !s.got && (now >= s.at + late && (lost || burst > 0) || hurry && burst > 0) {
                // 路径的上限可能已经变小，放不下的切成两段
                let len = (s.len as usize).min(room);
                if len < s.len as usize {
                    self.flight.insert(k + 1, Seg { len: s.len - len as u16, ..s });
                }
                self.flight[k] = Seg { len: len as u16, at: now, again: true, got: false };
                out(self.frame((at - self.una) as usize, len));
                burst = burst.saturating_sub(1);
            } else if !s.got && lost {
                wake = wake.min(s.at + late);
            } else if at >= self.top && burst == 0 {
                break;
            }
            at += self.flight[k].len as u64;
            k += 1;
        }

        let limit = self.edge.min(self.una + self.cwnd as u64);
        while self.flight.len() < PIECES {
            let at = (self.next - self.una) as usize;
            let left = (self.out.len() - at).min(room);
            let len = left.min(limit.saturating_sub(self.next) as usize);
            // 窗口只剩一小段时等确认，不切碎。
            if len == 0 || (len < left && !self.flight.is_empty()) {
                break;
            }
            if self.flight.is_empty() {
                wake = now + self.wait(late + 0.02);
            }
            out(self.frame(at, len));
            self.flight.push_back(Seg { len: len as u16, at: now, again: false, got: false });
            self.next += len as u64;
        }

        if !self.flight.is_empty() || self.out.is_empty() {
            return wake;
        }
        // 对端窗口已满，而腾出空间的通知可能丢失：隔一段时间用空帧询问一次，对端总会回确认。
        if now >= self.ask_at {
            out(self.frame(0, 0));
            self.ask_at = now + self.wait(late + 0.02);
            self.backoff = (self.backoff + 1).min(10);
        }
        self.ask_at
    }

    fn wait(&self, base: f64) -> f64 {
        (base * 2f64.powi(self.backoff)).min(SLOWEST)
    }

    /// 乱序收到的各个区间，相邻和重叠的合并。f 返回 false 时停止。
    fn ranges(&self, mut f: impl FnMut(u64, u64) -> bool) {
        let mut cur: Option<(u64, u64)> = None;
        for (&at, p) in &self.pieces {
            let end = at + p.len() as u64;
            match &mut cur {
                Some(c) if at <= c.1 => c.1 = c.1.max(end),
                _ => {
                    if cur.is_some_and(|c| !f(c.0, c.1)) {
                        return;
                    }
                    cur = Some((at, end));
                }
            }
        }
        cur.map(|c| f(c.0, c.1));
    }

    /// 从未确认内容的第 at 字节起取 len 字节，做成 STREAM 帧。
    fn frame(&self, at: usize, len: usize) -> Buf {
        let mut b = Control::Stream { offset: self.una + at as u64, data: &[] }.encode().unwrap();
        b[STREAM_LEN - 2..].copy_from_slice(&(len as u16).to_be_bytes());
        let (x, y) = self.out.as_slices();
        let cut = at.min(x.len());
        let head = &x[cut..(at + len).min(x.len()).max(cut)];
        b.extend_from_slice(head);
        b.extend_from_slice(&y[at - cut..][..len - head.len()]);
        b
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wwg_base::Rng;

    /// 单向链路：丢包、重复、随机时延（因此乱序）、限速。
    struct Wire {
        queue: BTreeMap<(u64, u64), Buf>,
        n: u64,
        free: f64,
        loss: f64,
        rate: f64,
        delay: f64,
        bytes: usize,
        /// 最长的排队时间。
        backlog: f64,
    }
    impl Wire {
        fn new(loss: f64, delay: f64, rate: f64) -> Wire {
            Wire { queue: BTreeMap::new(), n: 0, free: 0.0, loss, rate, delay, bytes: 0, backlog: 0.0 }
        }
        fn put(&mut self, now: f64, rng: &mut Rng, b: Buf) {
            self.bytes += b.len();
            self.free = self.free.max(now) + b.len() as f64 / self.rate;
            self.backlog = self.backlog.max(self.free - now);
            for _ in 0..1 + (rng.unit() < 0.05) as u32 {
                if rng.unit() >= self.loss {
                    let at = self.free + self.delay * rng.range(1.0, 1.4);
                    self.n += 1;
                    self.queue.insert(((at * 1e9) as u64, self.n), b.clone());
                }
            }
        }
    }
    fn next(w: &Wire) -> f64 {
        w.queue.first_key_value().map_or(f64::INFINITY, |x| x.0.0 as f64 / 1e9)
    }
    fn memory(s: &Stream) -> usize {
        s.held + s.waiting + s.msg.capacity() + s.pieces.len() * 40
    }
    fn message(k: usize, len: usize) -> Vec<u8> {
        let mut r = Rng(k as u64);
        (0..len).map(|_| r.next() as u8).collect()
    }

    /// 双向收发 sizes 给出的消息，返回用时、a 端发出的字节数、最长的排队时间。
    fn run(seed: u64, loss: f64, delay: f64, rate: f64, sizes: &[usize], mtu: impl Fn(f64) -> usize) -> (f64, usize, f64) {
        let mut rng = Rng(seed);
        let (mut s, mut w) = ([Stream::default(), Stream::default()], [Wire::new(loss, delay, rate), Wire::new(loss, delay, rate)]);
        let (mut sent, mut got, mut now) = ([0; 2], [0; 2], 0.0);
        let mut wake = [0.0f64; 2];
        loop {
            for i in 0..2 {
                while sent[i] < sizes.len() && s[i].send(&message(sent[i], sizes[sent[i]])) {
                    sent[i] += 1;
                }
                // 模拟上层有时来不及取
                while rng.unit() < 0.7 || got[i] == sizes.len() {
                    let Some(m) = s[i].recv() else { break };
                    assert!(m == message(got[i], sizes[got[i]]), "第 {} 条消息不一致", got[i]);
                    got[i] += 1;
                }
                let max = mtu(now);
                let wire = &mut w[i];
                wake[i] = s[i].poll(now, 2.2 * delay, max, |b| {
                    assert!(b.len() <= max);
                    wire.put(now, &mut rng, b);
                });
                assert!(wake[i] > now);
                assert!(memory(&s[i]) <= 2 * MESSAGE + 2 * WINDOW, "占用 {}", memory(&s[i]));
                if !s[i].ready.is_empty() {
                    wake[i] = wake[i].min(now + 0.001);
                }
            }
            if got == [sizes.len(); 2] && s.iter().all(|x| x.pending() == 0) {
                break;
            }
            now = wake[0].min(wake[1]).min(next(&w[0])).min(next(&w[1])).max(now + 1e-6);
            assert!(now < 600.0, "没有传完：{got:?}");
            for i in 0..2 {
                while next(&w[i]) <= now {
                    let b = w[i].queue.pop_first().unwrap().1;
                    match Control::decode(&b).unwrap() {
                        Control::Stream { offset, data } => s[1 - i].on_data(offset, data),
                        Control::StreamAck { next, window, held } => s[1 - i].on_ack(now, next, window, held),
                        _ => panic!(),
                    }
                }
            }
        }
        for s in &mut s {
            // 迟到的重复帧再引出一次确认，此后彻底安静
            s.poll(now, 0.1, 1400, |_| {});
            assert_eq!(s.poll(now, 0.1, 1400, |_| panic!()), f64::INFINITY);
            assert_eq!((s.out.capacity(), s.flight.capacity(), s.msg.capacity(), s.held, s.ready.capacity()), (0, 0, 0, 0, 0));
        }
        (now, w[0].bytes, w[0].backlog)
    }

    #[test]
    fn lossy_reordered_transfer() {
        let sizes: Vec<usize> = (0..60).map(|k| [0, 1, 5, 300, 1400, 9000, 70_000, 200_000][k % 8]).chain([MESSAGE]).collect();
        let total: usize = sizes.iter().map(|x| x + 4).sum();
        for (seed, loss) in [(1, 0.0), (2, 0.02), (3, 0.1), (4, 0.3)] {
            let (t, bytes, _) = run(seed, loss, 0.02, 20e6, &sizes, |_| 1400);
            println!("丢包 {loss}：{total} 字节用 {t:.2} 秒，发出 {bytes}");
            // 各方向 3 MB。丢得再多也不能停滞，多发的不超过一倍半
            assert!(t < if loss < 0.05 { 5.0 } else { 40.0 });
            assert!((bytes as f64) < total as f64 * if loss == 0.0 { 1.1 } else { 2.5 });
        }
    }
    /// 1 MB 的成员表，200 ms 往返，丢 10%。
    #[test]
    fn long_path() {
        let (t, ..) = run(5, 0.1, 0.09, 10e6, &[MESSAGE], |_| 1400);
        println!("200 ms、丢 10%：{t:.1} 秒");
        assert!(t < 12.0);
    }
    /// 慢链路：排队时延远大于上层给出的 RTT，不能因此不停重发。
    #[test]
    fn slow_link_is_not_flooded() {
        for (rate, size) in [(5e3, 100_000), (10e3, 100_000), (30e3, 300_000)] {
            let (t, bytes, backlog) = run(6, 0.0, 0.01, rate, &[size], |_| 1400);
            println!("{rate} 字节每秒：{t:.1} 秒，发出 {bytes}，最长排队 {backlog:.1} 秒");
            assert!((bytes as f64) < size as f64 * 1.35 && backlog < 5e4 / rate);
        }
    }
    /// 中断 5 秒，在途的数据和确认全部丢失；恢复后应当很快补完。
    #[test]
    fn outage() {
        // 最后一组：中断时已经没有新数据可发，得不到区间信息，只能靠超时逐步补。
        let cases = [(1, 5e6, 0.3, MESSAGE), (2, 5e6, 0.5, MESSAGE), (3, 1e6, 0.4, MESSAGE), (5, 2e5, 1.0, MESSAGE), (6, 5e6, 0.35, 200_000)];
        for (seed, rate, from, size) in cases {
            let (alone, _) = cut(seed, rate, 1e9, size);
            let (t, bytes) = cut(seed, rate, from, size);
            println!("{rate} 字节每秒，{from} 秒时中断：平时 {alone:.1} 秒，中断时 {t:.1} 秒，发出 {bytes}");
            assert!(t > 5.0 && t - alone < 13.0 && bytes < size * 3 / 2);
        }
    }
    fn cut(seed: u64, rate: f64, from: f64, size: usize) -> (f64, usize) {
        let mut rng = Rng(seed);
        let (mut a, mut b) = (Stream::default(), Stream::default());
        let (mut to, mut back) = (Wire::new(0.0, 0.05, rate), Wire::new(0.0, 0.05, rate));
        assert!(a.send(&message(1, size)));
        let mut now = 0.0;
        while b.recv().is_none() {
            let dead = (from..from + 5.0).contains(&now);
            let mut wake = a.poll(now, 0.12, 1400, |f| {
                if !dead {
                    to.put(now, &mut rng, f)
                }
            });
            wake = wake.min(b.poll(now, 0.12, 1400, |f| {
                if !dead {
                    back.put(now, &mut rng, f)
                }
            }));
            now = wake.min(next(&to)).min(next(&back)).max(now + 1e-6);
            while next(&to) <= now {
                let f = to.queue.pop_first().unwrap().1;
                let Some(Control::Stream { offset, data }) = Control::decode(&f) else { panic!() };
                b.on_data(offset, data);
            }
            while next(&back) <= now {
                let f = back.queue.pop_first().unwrap().1;
                let Some(Control::StreamAck { next, window, held }) = Control::decode(&f) else { panic!() };
                a.on_ack(now, next, window, held);
            }
        }
        (now, to.bytes)
    }
    /// 小消息丢了也要及时补上：每次一条，单程 50 到 70 毫秒，丢 20%，计到对端收到为止。
    #[test]
    fn small_messages() {
        let (mut total, mut rng) = (0.0, Rng(1));
        for _ in 0..500 {
            let (mut a, mut b, mut to, mut now) = (Stream::default(), Stream::default(), Wire::new(0.2, 0.05, 20e6), 0.0);
            a.send(b"hello");
            while b.recv().is_none() {
                let wake = a.poll(now, 0.12, 1400, |f| to.put(now, &mut rng, f));
                now = wake.min(next(&to));
                while next(&to) <= now {
                    let f = to.queue.pop_first().unwrap().1;
                    let Some(Control::Stream { offset, data }) = Control::decode(&f) else { panic!() };
                    b.on_data(offset, data);
                }
            }
            total += now;
        }
        println!("小消息平均 {:.3} 秒", total / 500.0);
        assert!(total / 500.0 < 0.13);
    }
    /// 传输途中路径上限变小又变大。
    #[test]
    fn mtu_changes() {
        run(7, 0.1, 0.02, 5e6, &[500_000; 4], |t| if (t * 5.0) as u64 & 1 == 0 { 1400 } else { 300 });
    }

    #[test]
    fn full_window_reopens() {
        let (mut a, mut b) = (Stream::default(), Stream::default());
        let m = vec![7; 100_000];
        for _ in 0..8 {
            assert!(a.send(&m));
        }
        // 对端不取消息，直到窗口用完；之后的询问越来越疏
        let (mut now, mut frames) = (0.0, 0);
        let step = |a: &mut Stream, b: &mut Stream, now: f64| {
            let (mut n, mut back) = (0, vec![]);
            let wake = a.poll(now, 0.01, 1400, |f| {
                n += 1;
                let Some(Control::Stream { offset, data }) = Control::decode(&f) else { panic!() };
                b.on_data(offset, data);
            });
            b.poll(now, 0.01, 1400, |f| back.push(f));
            for f in back {
                let Some(Control::StreamAck { next, window, held }) = Control::decode(&f) else { panic!() };
                a.on_ack(now, next, window, held);
            }
            (n, wake)
        };
        while now < 60.0 {
            let (n, wake) = step(&mut a, &mut b, now);
            frames = if now > 10.0 { frames + n } else { 0 };
            now = wake.min(now + 0.05).max(now + 0.001);
        }
        assert!(b.waiting >= WINDOW - 1400 && b.waiting < WINDOW + 2 * MESSAGE);
        assert!(frames < 10, "窗口关闭期间发了 {frames} 帧");
        // 取走之后立刻继续，不等下一次询问
        let (mut got, until) = (0, now + 0.5);
        while got < 8 {
            while let Some(x) = b.recv() {
                assert_eq!(x, m);
                got += 1;
            }
            step(&mut a, &mut b, now);
            now += 0.02;
            assert!(now < until);
        }
    }

    /// 休眠或长时间滞留之后才到的确认，不能让以后的丢失也等那么久才补。
    #[test]
    fn late_ack_does_not_delay_recovery() {
        for gap in [30.0, 3600.0] {
            let mut s = Stream::default();
            s.send(b"one");
            s.poll(1.0, 0.1, 1400, |_| {});
            let begin = 1.0 + gap;
            s.on_ack(begin, 7, 60_000, &[]);
            s.send(b"two");
            let wake = s.poll(begin, 0.1, 1400, |_| {}); // 丢失
            let mut n = 0;
            s.poll(wake, 0.1, 1400, |_| n += 1);
            assert!(n == 1 && wake <= begin + SLOWEST, "{wake}");
            // 之后几十次正常的确认就能恢复原来的速度
            s.on_ack(wake + 0.1, 14, 60_000, &[]);
            let mut now = wake + 1.0;
            for k in 0..40 {
                s.send(b"abc");
                s.poll(now, 0.1, 1400, |_| {});
                s.on_ack(now + 0.1, 21 + 7 * k, 60_000, &[]);
                now += 1.0;
            }
            s.send(b"end");
            assert!(s.poll(now, 0.1, 1400, |_| {}) < now + 0.5);
        }
    }
    /// 对端窗口关闭很久，询问已退避到 10 秒一次；重开后的第一批数据丢了，要照常很快补上。
    #[test]
    fn reopened_window_forgets_backoff() {
        let mut s = Stream { edge: 1004, ..Default::default() };
        s.send(&[1; 1500]);
        s.poll(0.0, 0.1, 1015, |_| {});
        s.on_ack(0.1, 1004, 0, &[]);
        let mut now = 0.1;
        while now < 100.0 {
            let mut asked = 0;
            let wake = s.poll(now, 0.1, 1015, |b| asked += (b.len() == STREAM_LEN) as u32);
            assert_eq!(asked, 1);
            s.on_ack(now + 0.1, 1004, 0, &[]);
            now = wake;
        }
        s.on_ack(now, 1004, 60_000, &[]);
        let wake = s.poll(now, 0.1, 1015, |b| assert_eq!(b.len(), STREAM_LEN + 500));
        assert!(wake < now + 0.3, "{}", wake - now);
    }
    /// 任意切分、重叠、重复、乱序的段，拼出的内容必须一样，乱序缓存要清空。
    #[test]
    fn overlapping_slices() {
        let mut rng = Rng(77);
        for _ in 0..200 {
            let list: Vec<Vec<u8>> = (0..30).map(|k| message(k, rng.below(3000) as usize)).collect();
            let all: Vec<u8> = list.iter().flat_map(|m| [&(m.len() as u32).to_be_bytes()[..], m].concat()).collect();
            let (mut s, mut got) = (Stream::default(), vec![]);
            while got.len() < list.len() {
                let at = (s.got + rng.below(6000)).saturating_sub(2000).min(all.len() as u64) as usize;
                let n = rng.below(1500).min((all.len() - at) as u64) as usize;
                s.on_data(at as u64, &all[at..at + n]);
                s.poll(0.0, 0.1, 1400, |_| {});
                got.extend(s.recv());
            }
            assert!(got == list && s.held == 0 && s.pieces.is_empty());
        }
    }

    /// 断了一阵之后换了路，等不到超时就要补发。
    #[test]
    fn hurry() {
        let (mut a, mut b) = (Stream::default(), Stream::default());
        let msg = vec![7; 5000];
        assert!(a.send(&msg));
        let mut lost = 0;
        a.poll(1.0, 0.05, 1200, |_| lost += 1);
        a.poll(1.05, 0.05, 1200, |_| panic!("还没有超时"));
        a.hurry();
        let mut list = vec![];
        a.poll(1.06, 0.05, 1200, |x| list.push(x));
        assert_eq!(list.len(), lost);
        for x in list {
            let Some(Control::Stream { offset, data }) = Control::decode(&x) else { panic!("不是 STREAM") };
            b.on_data(offset, data);
        }
        assert_eq!(b.recv(), Some(msg));
        a.poll(1.07, 0.05, 1200, |_| panic!("只补一遍"));
    }

    /// 已知缺了许多段时链路断开：补一遍之后就该越来越疏，而不是每个往返都全部重发。
    #[test]
    fn dead_link_is_left_alone() {
        let mut s = Stream::default();
        s.send(&[1; 14_000]);
        let mut n = 0;
        s.poll(0.0, 0.1, 1011, |_| n += 1);
        assert_eq!(n, 15);
        // 收到了 2、4、6…段
        let held: Vec<[u8; 8]> = (0..7).map(|k| (((2 * k + 1) * 1000) << 32 | 1000u64).to_be_bytes()).collect();
        s.on_ack(0.1, 0, 60_000, &held);
        let (mut now, mut frames) = (0.1, vec![]);
        while now < 100.0 {
            now = s.poll(now, 0.1, 1011, |b| frames.push((now, b.len()))).max(now + 0.001);
        }
        assert_eq!(frames.iter().filter(|f| f.0 < 0.2).count(), 7);
        assert!(frames.len() < 7 + 20, "{frames:?}");
    }

    #[test]
    fn limits_and_bad_lengths() {
        let mut s = Stream::default();
        assert!(!s.send(&vec![0; MESSAGE + 1]));
        let mut n = 0;
        while s.send(&vec![0; MESSAGE]) {
            n += 1;
        }
        assert_eq!(n, 3);
        assert!(s.send(b"small"));

        // 声明 1 MB 但不发内容：不预留内存
        let mut s = Stream::default();
        s.on_data(0, &(MESSAGE as u32).to_be_bytes());
        s.on_data(4, &[1; 100]);
        assert!(s.msg.capacity() <= 200 && !s.broken());
        // 声明过长
        let mut s = Stream::default();
        s.on_data(10, &[1; 100]);
        s.on_data(0, &[0, 0x10]);
        s.on_data(2, &[0, 1, 5, 5, 5, 5, 5, 5]);
        assert!(s.broken() && s.held == 0 && s.recv().is_none());
        s.on_data(10, &[1; 100]);
        assert_eq!(s.held, 0);
        // 确认没有发过的位置
        let mut s = Stream::default();
        s.send(b"hi");
        s.poll(1.0, 0.1, 1400, |_| {});
        s.on_ack(1.1, 7, 100, &[]);
        s.on_ack(1.1, u64::MAX, u32::MAX, &[]);
        assert_eq!(s.pending(), 6);
        s.on_ack(1.1, 6, 0, &[]);
        assert_eq!((s.pending(), s.poll(1.1, 0.1, 1400, |_| panic!())), (0, f64::INFINITY));
        // 窗口外的数据
        s.on_data(FIRST, &[1; 10]);
        s.on_data(u64::MAX, &[1; 10]);
        assert_eq!(s.held, 0);
    }

    #[test]
    fn flood_of_tiny_pieces_is_bounded() {
        let mut s = Stream::default();
        for k in 0..FIRST {
            s.on_data(1 + 2 * k, &[1]);
        }
        assert_eq!(s.pieces.len(), PIECES);
        s.on_data(0, &[0; 1200]); // 全是空消息
        for k in 0..200 {
            s.on_data(k * 1200, &[0; 1200]);
            s.poll(1.0, 0.1, 1400, |_| {});
        }
        assert!(s.waiting < WINDOW * 14, "{}", s.waiting);
        assert!(s.pieces.is_empty());
    }

    #[test]
    fn random_input() {
        let mut rng = Rng(8);
        for _ in 0..200 {
            let mut s = Stream::default();
            let mut now = 0.0;
            for _ in 0..2000 {
                now += 0.01;
                let near = |rng: &mut Rng, at: u64| match rng.below(10) {
                    0 => rng.next(),
                    _ => (at + rng.below(3000)).saturating_sub(1000),
                };
                let data: Vec<u8> = (0..rng.below(1500)).map(|_| if rng.below(3) == 0 { rng.next() as u8 & 15 } else { 0 }).collect();
                match rng.below(4) {
                    0 => {
                        s.send(&data);
                    }
                    1 => s.on_data(near(&mut rng, s.got), &data),
                    2 => {
                        let held: Vec<[u8; 8]> =
                            (0..rng.below(9)).map(|k| (((k * 1500 + rng.below(3000) * rng.below(3)) << 32) | rng.below(3000)).to_be_bytes()).collect();
                        s.on_ack(now, near(&mut rng, s.una), rng.next() as u32 >> rng.below(32), &held)
                    }
                    _ => {
                        s.poll(now, rng.unit(), rng.below(1600) as usize, |b| assert!(Control::decode(&b).is_some()));
                    }
                }
                if rng.below(3) == 0 {
                    s.recv();
                }
                assert!(memory(&s) < 14 * WINDOW + 2 * MESSAGE);
                assert_eq!(s.flight.iter().map(|x| x.len as u64).sum::<u64>(), s.next - s.una);
                // 第一段若当作已收到，就再也不会重发它
                assert!(s.flight.front().is_none_or(|x| !x.got));
            }
        }
    }

    #[test]
    fn idle_is_small() {
        assert!(size_of::<Stream>() <= 400, "{}", size_of::<Stream>());
        assert_eq!(Stream::default().poll(1.0, 0.1, 1400, |_| panic!()), f64::INFINITY);
    }
}
