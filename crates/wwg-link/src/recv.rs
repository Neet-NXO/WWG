//! 接收端：缺包登记、解码、按序交付、去抖、反馈与补包请求。
use crate::flows::Flows;
use crate::inner::*;
use crate::send::Sender;
use crate::seq::Seq;
use crate::*;
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use wwg_base::expand;
use wwg_fec::{Added, Decoder, Gaps, Gf, Plan, SPAN, Store};

/// 方程总数的上限。
const ROWS: usize = 480;
/// 修复包的窗口里缺的包超过这个比例，就先放着不解。
const MISSING: f64 = 0.45;
/// 去抖缓冲要让迟到的包中有这么大比例赶得上交付。
const COVER: f64 = 0.9;
/// 一帧反馈最多几条，保证在最小的路径 MTU 下也放得下。
const RUNS: usize = 160;
/// 最多留着多少条到达记录。每条通常代表连着的好几个包，线程停顿上百毫秒也够用。
const RECENT: usize = 4096;
/// 一次最多发几帧补包请求，每帧覆盖多少个编号。
const NACKS: u32 = 4;
const REACH: u64 = 8000;
/// 对端把往返时延报得再长，缺包也只留这么久，秒。
const PATIENCE: f64 = 10.0;
/// 往返为 rtt 时，缺包留多久才放弃，秒。
pub fn patience(rtt: f64) -> f64 {
    (8.0 * rtt).clamp(3.0, PATIENCE)
}
/// 同一线程上各条链路一共留着这么多个包，占用就算过大，留得多的要让出来。每个包占 1600 字节，合计约 100 MB；
/// 1 Gbps、往返 300 毫秒、丢两成时，一条链路最多用到三四万个。
const POOL: usize = if wwg_base::SMALL { 12 << 10 } else { 64 << 10 };
/// 让的时候，每条链路至少还可以留这么多个。
const LEAST: usize = 1024;

/// 一条链路留着的包数，以及被要求让到多少。
type Part = Rc<Cell<(usize, usize)>>;
thread_local! {
    /// 本线程上各条链路一共留着多少个包，以及留着包的各条链路。
    static HELD: RefCell<(usize, Vec<Part>)> = const { RefCell::new((0, vec![])) };
}
/// 一条链路在其中占的一份。
struct Share(Part);
impl Default for Share {
    fn default() -> Self {
        Share(Rc::new(Cell::new((0, usize::MAX))))
    }
}
impl Share {
    /// 现在留着 n 个；返回最多可以留几个。
    ///
    /// 合计超出时，从留得最多的开始让，不管是谁发现的：否则一条链路占满以后不再动，让的总是别人。
    /// 要让的那条记下来，下次轮到它时，就算合计已经回落也照样让。
    fn set(&mut self, n: usize) -> usize {
        HELD.with_borrow_mut(|(all, list)| {
            let (old, most) = self.0.replace((n, usize::MAX));
            *all = *all + n - old;
            if n > 0 && old == 0 {
                list.push(self.0.clone());
            } else if n == 0 && old > 0 {
                list.retain(|x| !Rc::ptr_eq(x, &self.0));
            }
            if *all <= POOL {
                return most;
            }
            // 每条都不超过 level 时，合计回到四分之三：多让一点，免得刚让完又超出。
            let mut sizes: Vec<usize> = list.iter().map(|x| x.get().0).collect();
            sizes.sort_unstable();
            let (mut left, mut level) = (POOL * 3 / 4, LEAST);
            for (i, &x) in sizes.iter().enumerate() {
                let each = left / (sizes.len() - i);
                if x >= each {
                    level = each.max(LEAST);
                    break;
                }
                left -= x;
            }
            for x in list.iter().filter(|x| x.get().0 > level) {
                x.set((x.get().0, level));
            }
            let most = most.min(self.0.replace((n, usize::MAX)).1);
            // 该让的那条迟迟轮不到，合计还在涨：谁轮到谁先让一半，把内存封住。
            if *all > POOL + POOL / 4 { most.min((level / 2).max(LEAST)) } else { most }
        })
    }
    fn held(&self) -> usize {
        self.0.get().0
    }
}
impl Drop for Share {
    fn drop(&mut self) {
        self.set(0);
    }
}

#[derive(Debug)]
struct Known {
    sym: Buf,   // 还没收到时为空
    since: f64, // 应到时刻
    done: bool, // 已经交付
}
/// 按编号存放收到的源包，和缺包登记表合起来供解码查询。
struct Book<'a>(&'a Seq<Known>, &'a Gaps);
impl Store for Book<'_> {
    fn symbol(&self, sid: u64) -> Option<&[u8]> {
        self.0.get(sid).filter(|k| !k.sym.is_vacant()).map(|k| &k.sym[..])
    }
    fn missing(&self, sid: u64) -> bool {
        self.1.has(sid)
    }
}
/// 收到但还没用上的修复包。系数到用的时候再生成：多半修复包轮到时窗口里已经不缺包。
struct Repair {
    first: u64, // 窗口最旧的源包
    plan: Plan,
    d: Buf,
}
/// 同一时刻到达的一串连续包号。
#[derive(Clone, Copy)]
struct Run {
    key: u32, // S 1 位 ‖ 包号低 31 位
    n: u8,    // 个数减一
    at: f64,
}
#[derive(Clone, Copy, PartialEq)]
enum How {
    Late,
    Solved,
    Resent,
}

pub(crate) struct Receiver {
    tuning: Rc<Tuning>,
    gf: &'static Gf,
    known: Seq<Known>, // 末尾就是下一个应到的源包
    freed: u64,        // 此前的源符号已经归还
    missing: Gaps,
    decoder: Decoder,
    deliver: u64, // 下一个要交付的源包
    w: u64,       // 对端的编码窗口跨度
    peer_fec: bool,
    peer_rtt: f64,
    reorder: f64,
    slack: f64,            // 重传等待时间的放宽倍数，1 到 4
    lates: (u32, u32),     // 迟到的原包数，其中在 reorder 以内到达的
    rate: f64,             // 源包编号增加的速率，每秒
    mark: (f64, u64, u64), // 上次计算速率的时刻，当时的编号和收到的个数
    leaps: (f64, f64),     // 编号还可以往前跳多少个，算出它的时刻
    share: Share,
    pending: VecDeque<(f64, Repair)>, // 等待乱序包到齐的修复包
    behind: bool,                     // 解码跟不上收包
    later: VecDeque<(f64, Repair)>,   // 缺包太多，暂时放着的修复包
    looked: f64,
    asked: u64, // 此前的缺包都已经请求重传
    again: u64, // 重复请求轮到了哪里
    turn: usize,
    recent: VecDeque<Run>,
    marks: VecDeque<usize>, // 最近几次反馈各新增了多少条
    added: usize,           // 上次反馈之后新增的条数
    fresh: u32,             // 上次反馈之后收到的包数
    latest: f64,            // 最近一次收到包的时刻
    last_fb: f64,
    pace: (f64, u32), // 隔多久、或者收到多少个包之后发下一次反馈
    jb_on: bool,
    jb: f64,                 // 去抖缓冲的延迟：每个包在应到时刻之后这么久才交付
    events: (u32, u32, f64), // 本轮迟到的包数，其中赶上交付的，本轮开始时刻
    judged: u64,             // 上次没有迟到而调低缓冲时的编号
    wake: f64,               // 缓冲中下一个包的交付时刻
    st: Stats,
}

impl Receiver {
    pub fn new(t: f64, tuning: Rc<Tuning>) -> Self {
        Receiver {
            tuning,
            gf: wwg_fec::gf(),
            known: Seq::default(),
            freed: 0,
            missing: Gaps::default(),
            decoder: Decoder::default(),
            deliver: 0,
            w: 0,
            peer_fec: false,
            peer_rtt: 0.1,
            reorder: 0.0,
            slack: 1.0,
            lates: (0, 0),
            rate: 0.0,
            mark: (t, 0, 0),
            leaps: (0.0, 0.0),
            share: Share::default(),
            pending: VecDeque::new(),
            behind: false,
            later: VecDeque::new(),
            looked: 0.0,
            asked: 0,
            again: 0,
            turn: 0,
            recent: VecDeque::new(),
            marks: VecDeque::new(),
            added: 0,
            fresh: 0,
            latest: t,
            last_fb: 0.0,
            pace: (0.005, 200),
            jb_on: false,
            jb: 0.0,
            events: (0, 0, t),
            judged: 0,
            wake: f64::INFINITY,
            st: Stats::default(),
        }
    }
    fn hi(&self) -> u64 {
        self.known.end()
    }

    /// 记下一个计入流控的包，等着反馈给对端。
    pub fn arrived(&mut self, class: u8, pn: u64, t: f64) {
        self.fresh += 1;
        self.latest = self.latest.max(t);
        let key = (class as u32) << 31 | pn as u32 & 0x7fff_ffff;
        // 同一批里源包和修复包交错到达，所以往回多看几条。
        for r in self.recent.iter_mut().rev().take(self.added.min(4)) {
            if r.at == t && r.n < 255 && r.key + r.n as u32 + 1 == key {
                r.n += 1;
                return;
            }
        }
        if self.recent.len() >= RECENT {
            // 最早的多半已经报过。marks 从早到晚对应 recent 的各段，一起减。
            self.recent.pop_front();
            *self.marks.iter_mut().find(|n| **n > 0).unwrap_or(&mut self.added) -= 1;
            self.st.over += 1;
        }
        self.recent.push_back(Run { key, n: 0, at: t });
        self.added += 1;
    }
    /// 真正收到过多少个源包。
    fn got(&self) -> u64 {
        self.st.expected - self.st.missed
    }
    /// 编号能不能一次往前跳 n 个。每跳过一个都要登记，而一个很短的包就能让编号跳几万，所以限制总量：
    /// 每秒几百万个，远高于能达到的发包速率。
    fn leap(&mut self, t: f64, n: u64) -> bool {
        let left = (self.leaps.0 + (t - self.leaps.1) * (32 * RING) as f64).min((RING / 2) as f64);
        let ok = n as f64 <= left;
        self.leaps = (if ok { left - n as f64 } else { left }, t);
        ok
    }

    /// 编号跳到 upto：中间的都登记为缺。
    fn grow(&mut self, t: f64, upto: u64, q: &mut Flows, sink: &mut impl Sink) {
        let Some(n) = upto.checked_sub(self.hi()).filter(|&n| n > 0) else { return };
        self.st.expected += n;
        self.st.missed += n;
        if n > RING / 2 || self.known.len() as u64 + n > 2 * RING || n > 64 && !self.leap(t, n) {
            // 中断太久，中间的不可能再补回来：把手上的全部交付，从新的位置重新开始。
            self.release_all(t, q, sink);
            self.st.gone += n - 1;
            self.known = Seq::at(upto - 1);
            self.missing = Gaps::starting(upto - 1);
            (self.freed, self.deliver) = (upto - 1, upto - 1);
            self.decoder.clear();
            (self.pending, self.later) = Default::default();
            self.mark = (t, upto, self.got());
        }
        self.missing.grow(upto, t);
        while self.hi() < upto {
            self.known.push(Known { sym: Buf::default(), since: t, done: false });
        }
    }
    fn release_all(&mut self, t: f64, q: &mut Flows, sink: &mut impl Sink) {
        self.st.gone += self.missing.len() as u64;
        while self.deliver < self.hi() {
            self.hand_over(t, self.deliver, q, sink);
            self.deliver += 1;
        }
    }
    /// 按序轮到它时交付；已经提前交付过的跳过。
    fn hand_over(&mut self, t: f64, sid: u64, q: &mut Flows, sink: &mut impl Sink) {
        if let Some(k) = self.known.get_mut(sid).filter(|k| !k.done && !k.sym.is_vacant()) {
            k.done = true;
            self.st.wait_out.0 += t - k.since;
            self.st.wait_out.1 += 1.0;
            give(&mut self.st, frame(&k.sym), q, sink);
        }
    }

    pub fn on_source(&mut self, t: f64, pn: u64, sym: Buf, q: &mut Flows, sink: &mut impl Sink) {
        if pn == self.hi() {
            // 按序到达，占多数：不必登记缺包，也不会出现在任何方程里。
            self.st.expected += 1;
            let done = is_urgent(frame(&sym)) && self.missing.next(self.deliver, pn).is_some();
            if done {
                give(&mut self.st, frame(&sym), q, sink);
            }
            self.missing.skip();
            self.known.push(Known { sym, since: t, done });
        } else {
            self.grow(t, pn + 1, q, sink);
            self.found(t, pn, sym, How::Late, q, sink);
        }
    }

    pub fn on_rtx(&mut self, t: f64, m: &[u8], q: &mut Flows, sink: &mut impl Sink) {
        let Some((head, body)) = m.split_at_checked(4) else { return };
        let sid = expand(self.hi(), u32::from_be_bytes([0, head[1], head[2], head[3]]) as u64, 24);
        self.grow(t, sid + 1, q, sink);
        if self.missing.has(sid) {
            self.found(t, sid, Buf::symbol(&body[..frame_len(body)]), How::Resent, q, sink);
        }
    }

    pub fn on_repair(&mut self, t: f64, pn: u64, m: &[u8], q: &mut Flows, sink: &mut impl Sink) {
        let Some((h, body)) = m.split_first_chunk() else { return };
        let plan = Plan::read(pn, self.hi(), h);
        let e = plan.e;
        let Some(first) = plan.first() else { return };
        self.grow(t, e + 1, q, sink);
        self.w = plan.w * plan.stride;
        self.st.repairs += 1;
        // 窗口里一个都不缺，直接丢掉。装满时丢新到的：若丢最早的，速率一高，
        // 每个修复包都会在等满乱序时间之前被挤掉，FEC 完全失效。
        if self.missing.next(first, e + 1).is_some() && self.pending.len() < 4096 {
            let mut d = Buf::new();
            d.extend_from_slice(body);
            self.pending.push_back((t, Repair { first, plan, d }));
        }
    }

    pub fn on_policy(&mut self, t: f64, m: &[u8], q: &mut Flows, sink: &mut impl Sink) {
        if m.len() < 16 {
            return;
        }
        let long = |i: usize| u32::from_be_bytes(m[i..i + 4].try_into().unwrap()) as f64 * 1e-6;
        self.grow(t, be40(&m[1..]), q, sink);
        let w = u16::from_be_bytes([m[6], m[7]]) as u64;
        self.peer_fec = w > 0;
        if w > 0 {
            self.w = w.min(SPAN);
        }
        // 多承载的乱序等待：取实测迟到时间的 95 分位，而不是最大值。
        // 按最慢的一条等，几百条承载时每个修复包都要白等上百毫秒，FEC 就来不及补。
        let (n, ok) = self.lates;
        if long(12) == 0.0 {
            self.reorder = 0.0;
        } else {
            if self.reorder == 0.0 {
                self.reorder = 0.005;
            }
            if n >= 20 {
                self.reorder *= 1.0 + 0.95 - ok as f64 / n as f64;
                self.lates = (0, 0);
            }
            self.reorder = self.reorder.clamp(0.0005, 0.25 * self.peer_rtt + 0.005);
        }
        if t - self.mark.0 > 0.02 {
            // 对端可以让编号随意往前跳，所以不超过实际收到的两倍；丢包不到一半时两者相同。
            let n = (self.hi() - self.mark.1).min(2 * (self.got() - self.mark.2));
            self.rate += (n as f64 / (t - self.mark.0) - self.rate) * 0.3;
            self.mark = (t, self.hi(), self.got());
        }
        self.peer_rtt = long(8).clamp(0.0005, 10.0);
    }

    /// 得到了一个登记为缺的源包，代入各方程；由此解出的也一并登记。
    fn found(&mut self, t: f64, sid: u64, sym: Buf, how: How, q: &mut Flows, sink: &mut impl Sink) {
        if self.missing.has(sid) {
            self.learn(t, sid, sym, how, q, sink);
            self.decoder.learned(self.gf, &Book(&self.known, &self.missing), sid);
            self.trim(sid);
            self.drain(t, q, sink);
        }
    }
    fn drain(&mut self, t: f64, q: &mut Flows, sink: &mut impl Sink) {
        for (sid, sym) in std::mem::take(&mut self.decoder.solved) {
            self.learn(t, sid, sym, How::Solved, q, sink);
            self.trim(sid);
        }
    }
    /// 编号早于 freed 的，用完立即归还。
    fn trim(&mut self, sid: u64) {
        if sid < self.freed
            && let Some(k) = self.known.get_mut(sid)
        {
            k.sym = Buf::default();
        }
    }
    fn learn(&mut self, t: f64, sid: u64, sym: Buf, how: How, q: &mut Flows, sink: &mut impl Sink) {
        let Some((since, asked)) = self.missing.remove(sid) else { return };
        match how {
            How::Late => {
                self.st.missed -= 1;
                if asked {
                    // 刚请求重传，原包就到了：等得不够久，放宽。
                    self.slack = (self.slack * 1.02).min(4.0);
                }
                if self.reorder > 0.0 && t > since {
                    self.lates.0 += 1;
                    self.lates.1 += (t - since <= self.reorder) as u32;
                }
            }
            How::Solved => self.st.fixed += 1,
            How::Resent => {
                self.st.refetched += 1;
                self.slack = (self.slack * 0.98).max(1.0); // 重传确实有用：可以早一点请求
            }
        }
        // 去抖缓冲的依据：缺过的包比应到时刻晚了多久才拿到。
        if t > since && how != How::Late {
            self.events.0 += 1;
            self.events.1 += (t - since <= self.jb) as u32;
        }
        let done = sid < self.deliver || (sid > self.deliver && is_urgent(frame(&sym)));
        if done {
            give(&mut self.st, frame(&sym), q, sink);
        }
        if let Some(k) = self.known.get_mut(sid) {
            *k = Known { sym, since, done };
        }
    }

    /// 按序交付：到齐的都交，缺的最多等 hold。
    pub fn flush(&mut self, t: f64, q: &mut Flows, sink: &mut impl Sink) {
        let hold = (self.tuning.hold * self.peer_rtt).max(if self.reorder > 0.0 { self.reorder + 0.002 } else { 0.0 }).max(self.jb);
        self.wake = f64::INFINITY;
        while self.deliver < self.hi() {
            let sid = self.deliver;
            let Some(k) = self.known.get(sid) else { break };
            if k.sym.is_vacant() {
                if self.missing.has(sid) && t - k.since < hold {
                    self.wake = k.since + hold;
                    break;
                }
            } else if !k.done {
                // 提前半毫秒以内的一起放行，便于合并写入。
                if self.jb_on && t + 0.0005 < k.since + self.jb {
                    self.wake = k.since + self.jb;
                    break;
                }
                self.hand_over(t, sid, q, sink);
            }
            self.deliver += 1;
        }
    }

    /// 调整去抖缓冲：让迟到的包中有九成赶得上交付。没有迟到时回落到 0。
    fn jitter(&mut self, t: f64) {
        // 只有多承载才需要：各承载快慢不一，时延一直在抖，缓冲也一直开着。
        // 单承载的迟到只来自偶尔的补包；为它临时打开缓冲，时延会整体跳高十几毫秒，
        // 正在快速增长的 CUBIC 会误以为链路堵了而停止加速。
        if self.tuning.jitter <= 0.0 || self.reorder == 0.0 {
            (self.jb, self.jb_on, self.events) = (0.0, false, (0, 0, t));
            return;
        }
        let (n, ok, since) = self.events;
        let rtt = self.peer_rtt;
        if n >= 8 && t - since > 0.02 || n > 0 && t - since > 0.25 {
            self.jb += 0.1 * rtt * (COVER - ok as f64 / n as f64);
        } else if t - since > 0.5 && self.hi() > self.judged + 100 {
            // 收到的包够多，没有迟到才作数。空闲时不调低：否则下一条连接刚起步，缓冲又重新打开，
            // 时延忽然升高，CUBIC 会当成排队而停止加速。
            self.judged = self.hi();
            self.jb *= 0.9;
            if self.jb < 0.0005 {
                self.jb = 0.0;
            }
        } else {
            return;
        }
        self.jb = self.jb.clamp(0.0, self.tuning.jitter * rtt);
        // CUBIC 的 HyStart 只在时延升高超过往返的 1/8（4 至 16 ms）时才退出快速增长；
        // 抖动比这小就不必缓冲，省下延迟，也不打散批量写入。
        let bar = (rtt / 8.0).clamp(0.004, 0.016);
        self.jb_on = self.jb > if self.jb_on { 0.5 * bar } else { bar };
        self.events = (0, 0, t);
    }

    /// 把等够了乱序时间的修复包交给解码器。
    fn decode(&mut self, t: f64, env: &Env, q: &mut Flows, sink: &mut impl Sink) {
        // 多承载时，等更慢的承载上的包到齐后再用修复包，否则会把迟到的包当成缺包去解。
        // 解码有时间预算：算力不足时修复包留到下一次，太多时丢弃，改由重传补齐，不能让收包停下来。
        let start = if self.pending.is_empty() { 0.0 } else { (env.clock)() };
        while self.pending.front().is_some_and(|x| env.seen - x.0 >= self.reorder) && (env.clock)() - start < 0.001 {
            let (at, r) = self.pending.pop_front().unwrap();
            // 窗口里大半的包还在路上：先放一放，等它们到了再用，丢掉就少了一份冗余。
            // 实际丢包到不了这么多，冗余也补不了这么多，硬解只会让方程越积越多。运算量由解码器另外封顶。
            let most = (MISSING * (r.plan.w * r.plan.stride) as f64).max(8.0) as usize;
            let gaps = self.missing.range(r.first, r.plan.e + 1).take(most + 1).count();
            if gaps == 0 {
                continue;
            }
            if gaps > most {
                if self.later.len() < 1024 {
                    self.later.push_back((at, r));
                }
                continue;
            }
            let k = self.decoder.add(self.gf, &Book(&self.known, &self.missing), r.plan, r.d);
            self.st.useful += (k == Added::Useful) as u64;
            self.drain(t, q, sink);
        }
        // 这时最早的一个仍然超时，才是算力不足。下面放回来的本来就旧，不能算，否则对端会误以为本机跟不上而限速。
        self.behind = self.pending.front().is_some_and(|x| t - x.0 > 4.0 * self.reorder + self.tuning.lag);
        // 放着的修复包每隔一个乱序时间重看一次，太旧的丢弃。
        if t - self.looked > self.reorder.max(0.005) {
            self.looked = t;
            let keep = (4.0 * self.reorder).max(0.02);
            while let Some((at, r)) = self.later.pop_front() {
                if t - at < keep {
                    self.pending.push_front((at, r));
                }
            }
        }
    }

    /// 缺包留多久才放弃，秒。
    fn patience(&self) -> f64 {
        patience(self.peer_rtt)
    }

    /// 判定哪些缺包要请求重传，哪些放弃；返回是否还有缺包没到请求的时候。
    /// 编号越大，应到时刻越晚，所以都从最早的看起，遇到还没到时候的就停；请求过的不再看。
    fn ask(&mut self, t: f64, seen: f64) -> bool {
        if self.missing.is_empty() {
            return false;
        }
        let (rtt, reorder) = (self.peer_rtt, self.reorder);
        // 有 FEC 时，还要等覆盖它的修复包全部到达并用上。
        let wait = 3.0 * reorder * self.slack + if reorder > 0.0 && self.peer_fec { self.w as f64 / self.rate.max(100.0) } else { 0.0 };
        let late = wait.min((3.0 * reorder).max(0.6 * rtt));
        // 修复包还有积压时，按积压中最早的一个计算：它可能正好补上这些缺包。
        let seen = self.pending.front().map_or(seen, |x| seen.min(x.0 + reorder));
        let (hi, w, last) = (self.hi(), self.w, self.patience());
        while let Some((sid, _)) = self.missing.first().filter(|x| t - x.1 > last || hi - x.0 > RING - 8192) {
            self.missing.remove(sid);
            self.st.gone += 1;
        }
        while let Some(sid) = self.missing.next(self.asked, u64::MAX) {
            let since = self.missing.since(sid).unwrap();
            let age = t - since;
            let due = if self.peer_fec { sid + w + 4 < hi || age > 0.4 * rtt + 0.01 + 2.0 * reorder } else { hi - sid >= 4 || age > 0.01 };
            if seen - since <= late || !due {
                return true;
            }
            self.missing.ask(sid);
            self.asked = sid + 1;
        }
        self.asked = hi;
        false
    }

    /// 归还不会再用到的源符号和方程。留多久按各包自己的应到时刻算：对端停发、猛跳编号，都不会让它们多留。
    fn release(&mut self, t: f64) {
        let near = 2 * self.w.max(32);
        // 方程至少留到重传到达：过早丢掉方程，它的主元也得逐个重传，残余丢包会放大一二十倍。
        let floor = if self.decoder.is_empty() {
            0
        } else {
            let old = t - (3.0 * self.reorder + 2.0 * self.peer_rtt).min(PATIENCE);
            self.known.split(|k| k.since < old).saturating_sub(near)
        };
        self.decoder.prune(floor, ROWS);
        // 源符号只留到不会再有修复包用到它。
        let old = t - (4.0 * self.reorder + 0.05).min(3.0);
        while self.freed < self.deliver && self.known.get(self.freed + near + 256).is_some_and(|k| k.since < old) {
            self.free();
        }
        while self.known.front().is_some() {
            let sid = self.known.base();
            if !(sid < self.freed && !self.missing.has(sid)) && self.known.len() < RING as usize {
                break;
            }
            self.missing.remove(sid);
            self.known.pop();
        }
        let base = self.known.base();
        (self.freed, self.deliver) = (self.freed.max(base), self.deliver.max(base));
    }
    /// 归还最早的一个源符号。
    fn free(&mut self) {
        if let Some(k) = self.known.get_mut(self.freed) {
            k.sym = Buf::default();
        }
        self.freed += 1;
    }
    /// 手上留着多少个包，包括还没用上的修复包。
    fn held(&self) -> usize {
        (self.hi() - self.freed) as usize + self.pending.len() + self.later.len()
    }
    /// 各链路合计占用过大，而这一条留得偏多：最早的不再等，立即交付、归还，只留 most 个。
    fn squeeze(&mut self, t: f64, most: usize, q: &mut Flows, sink: &mut impl Sink) {
        if self.pending.len() + self.later.len() > most / 2 {
            (self.pending, self.later) = Default::default();
        }
        let edge = self.freed + self.held().saturating_sub(most) as u64;
        while self.freed < edge {
            if self.deliver == self.freed {
                self.hand_over(t, self.deliver, q, sink);
                self.deliver += 1;
            }
            self.free();
        }
        self.st.over += 1;
    }

    /// 定期任务：解码、判定过期、发送反馈与补包请求。返回下次应当醒来的时间。
    pub fn tick(&mut self, t: f64, env: &Env, s: &mut Sender, out: &mut impl Outlet, sink: &mut impl Sink) -> f64 {
        self.decode(t, env, &mut s.queue, sink);
        let undecided = self.ask(t, env.seen);
        self.jitter(t);
        self.flush(t, &mut s.queue, sink);
        self.release(t);
        let most = self.share.set(self.held());
        if self.share.held() > most {
            self.squeeze(t, most, &mut s.queue, sink);
            self.share.set(self.held());
        }
        if self.fresh >= self.pace.1 || (self.fresh > 0 && t - self.last_fb > self.pace.0) {
            self.feedback(t, s, out);
        }
        // 请求过的还没补到，却什么也收不到了：请求或重传可能丢了，对端又已经停发。过一个多往返再要一次，到放弃为止。
        let again = if self.missing.next(0, self.asked).is_some() { self.last_fb + 1.5 * self.peer_rtt + 0.03 } else { f64::INFINITY };
        if t >= again {
            self.feedback(t, s, out);
        }
        let mut wake = self.wake.min(again.max(t + 0.002));
        if self.fresh > 0 {
            wake = wake.min(self.last_fb + self.pace.0 + 0.0001);
        }
        if undecided || !self.pending.is_empty() || !self.later.is_empty() {
            wake = wake.min(t + 0.002);
        } else if let Some((_, since)) = self.missing.first() {
            // 都已经请求过，下一件事是判定最早的一个过期。
            wake = wake.min((since + self.patience()).max(t) + 0.002);
        }
        if wake.is_infinite() && self.latest > 0.0 {
            // 空闲十秒后收回内存。
            if t - self.latest < 10.0 {
                return self.latest + 10.1;
            }
            self.shrink();
        }
        wake
    }
    fn shrink(&mut self) {
        while self.known.pop().is_some() {}
        (self.freed, self.deliver, self.latest) = (self.hi(), self.hi(), 0.0);
        self.known.shrink();
        self.missing.shrink();
        self.decoder.clear();
        self.decoder.solved = vec![];
        (self.pending, self.later, self.recent, self.marks) = Default::default();
        (self.added, self.fresh, self.rate) = (0, 0, 0.0);
        self.share.set(0);
    }

    fn feedback(&mut self, t: f64, s: &mut Sender, out: &mut impl Outlet) {
        let fresh = std::mem::take(&mut self.fresh);
        // 写死的间隔会在线上露出一个固定的节拍，所以每次重抽；平均仍是 5 毫秒、200 个包。
        (self.last_fb, self.pace) = (t, (s.rng.range(0.0035, 0.0065), 160 + s.rng.below(81) as u32));
        let Some(via) = s.return_path(t, &mut self.turn) else {
            // 没有路径可以回，等有了再说也已经没用。
            (self.recent, self.marks, self.added) = Default::default();
            return;
        };
        // 每条记录在连续 3 次反馈中重复，容忍反馈包丢失。
        self.marks.push_back(std::mem::take(&mut self.added));
        if self.marks.len() > 3 {
            let old = self.marks.pop_front().unwrap();
            self.recent.drain(..old);
        }
        // 对端据此调整：解码落后太多记为过载，否则是本线程的占用率。
        let load = if self.behind { 255 } else { (s.busy.clamp(0.0, 1.0) * 250.0) as u8 };
        // 收包时刻可能晚于调用者给的 t；基准取较晚的，否则单向时延会被低估几毫秒，
        // 使最小时延基线长期偏低，流控误以为一直在排队。
        let base = (t.max(self.latest) * 1e6).ceil();
        let mut m = Vec::with_capacity(1200);
        for part in self.recent.make_contiguous().chunks(RUNS) {
            m.clear();
            m.extend_from_slice(&[FEEDBACK, load]);
            m.extend_from_slice(&(base as u64).to_be_bytes());
            m.push(part.len() as u8);
            for r in part {
                let d = ((base - r.at * 1e6) * 0.1).clamp(0.0, 65535.0) as u16;
                m.extend_from_slice(&r.key.to_be_bytes());
                m.push(r.n);
                m.extend_from_slice(&d.to_be_bytes());
            }
            pad(&mut m, s);
            s.send_plain(via, &m, out);
        }
        // asked 之前还缺的都要请求。第一帧总是最新的一段，多半已经包含全部；更早的从上次停下的地方接着发，到头再绕回来。
        // 帧数随收到的包数而定，否则几个很短的包就能换来一长串请求。
        let mut left = (2 + fresh / 16).min(NACKS);
        let (edge, again) = (self.asked.saturating_sub(REACH), self.again);
        for (mut at, end) in [(edge, self.asked), (again, edge), (0, again.min(edge))] {
            while left > 0
                && let Some(base) = self.missing.next(at, end)
            {
                m.clear();
                m.push(NACK);
                m.extend_from_slice(&base.to_be_bytes()[3..]);
                m.extend_from_slice(&[0, 0]);
                at = (base + REACH).min(end);
                for sid in self.missing.range(base, at) {
                    let i = (sid - base) as usize;
                    m.resize(m.len().max(9 + i / 8), 0);
                    m[8 + i / 8] |= 1 << (i % 8);
                }
                let n = (m.len() - 8) as u16;
                m[6..8].copy_from_slice(&n.to_be_bytes());
                pad(&mut m, s);
                s.send_plain(via, &m, out);
                left -= 1;
                if end <= edge {
                    self.again = at;
                }
            }
        }
    }

    pub fn stats(&self, st: &mut Stats) {
        let r = &self.st;
        (st.expected, st.missed, st.fixed, st.refetched, st.gone) = (r.expected, r.missed, r.fixed, r.refetched, r.gone);
        (st.repairs, st.useful, st.inner_rx, st.wait_out) = (r.repairs, r.useful, r.inner_rx, r.wait_out);
        st.over = r.over + self.decoder.over;
    }
}

/// 控制包都加随机长度的填充，否则装满的反馈总是同样长。最长 1171 字节，经 IPv6 和中继也不超过 1280。
fn pad(m: &mut Vec<u8>, s: &mut Sender) {
    m.resize(m.len() + s.rng.below(41) as usize, 0);
}
/// 把一个内层包交给本机；需要时让上层先调小确认包里的接收窗口。
fn give(st: &mut Stats, p: &[u8], q: &mut Flows, sink: &mut impl Sink) {
    st.inner_rx += p.len() as u64;
    let window = q.reply(p);
    sink.deliver(p, window);
}

#[cfg(test)]
mod tests {
    use super::*;
    use wwg_base::pool_bytes;

    #[derive(Default)]
    struct Far(Vec<Vec<u8>>);
    impl Outlet for Far {
        fn send(&mut self, _: u16, _: u8, _: u64, body: &[u8]) {
            self.0.push(body.to_vec());
        }
    }
    struct Count(u64);
    impl Sink for Count {
        fn deliver(&mut self, _: &[u8], _: Option<u16>) {
            self.0 += 1;
        }
        fn control(&mut self, _: u16, _: &[u8]) {}
    }
    /// 一条链路，对端的包由测试随意构造。
    struct Peer {
        link: Link,
        t: f64,
        pn: u64,
        out: Far,
        app: Count,
    }
    impl Peer {
        fn new() -> Peer {
            let mut link = Link::new(1000.0, Rc::default(), 1);
            link.add_path(1000.0, PathConf { group: 0, penalty: 0.0, relay: false, reliable: false, mtu: 1420, overhead: 52, rtt: 0.05, proven: true });
            Peer { link, t: 1000.0, pn: 0, out: Far::default(), app: Count(0) }
        }
        fn give(&mut self, class: u8, pn: u64, body: &[u8]) {
            let mut buf = Buf::new();
            buf.datagram(body.len() + 8)[8..].copy_from_slice(body);
            self.link.on_packet(self.t, 0, class, pn, &mut buf, body.len(), &mut self.app);
        }
        fn source(&mut self, sid: u64) {
            self.give(0, sid, &[0x90, 1]);
        }
        fn other(&mut self, body: &[u8]) {
            self.pn += 1;
            self.give(1, self.pn, body);
        }
        fn policy(&mut self, next: u64, w: u16, rtt: f64) {
            let mut m = vec![POLICY];
            m.extend_from_slice(&next.to_be_bytes()[3..]);
            m.extend_from_slice(&w.to_be_bytes());
            m.extend_from_slice(&((rtt * 1e6) as u32).to_be_bytes());
            m.extend_from_slice(&[0; 4]);
            self.other(&m);
        }
        fn poll(&mut self) -> f64 {
            self.out.0.clear();
            let env = Env { seen: self.t, busy: 0.2, clock: || 0.0 };
            self.link.poll(self.t, &env, &mut self.out, &mut self.app)
        }
    }

    #[test]
    fn claims_do_not_hold_memory() {
        let mut p = Peer::new();
        p.policy(0, 65535, 10.0);
        for i in 0..60_000 {
            p.t += 2e-5;
            p.source(i);
            if i % 64 == 0 {
                p.poll();
            }
        }
        assert!(pool_bytes() < 30 << 20, "{}", pool_bytes());
        // 停下来以后，每隔几秒一个包，不能让它们一直留着。
        for i in 0..3 {
            p.t += 3.0;
            p.source(60_000 + i);
            p.poll();
        }
        assert!(p.link.r.held() as u64 <= 2 * SPAN + 256 + 3, "{}", p.link.r.held());
        assert_eq!(p.app.0, 60_003);
    }

    #[test]
    fn leaps_are_bounded() {
        for step in [RING / 2, 1000, 64] {
            let mut p = Peer::new();
            let mut most = 0;
            for i in 1..5000 {
                p.policy(i * step, 0, 0.1);
                most = most.max(p.link.r.known.len());
            }
            assert!(most as u64 <= 2 * RING, "{most}");
            // 不靠零碎的小跳时，跳得再多也很快用完额度。
            assert!(step == 64 || most as u64 <= RING / 2 + step, "{most}");
        }
        // 正常的缺口照常登记，高速长路径上的也一样。
        let mut p = Peer::new();
        for i in 1..100 {
            p.t += 0.1;
            p.policy(i * RING / 8, 0, 0.1);
            assert!(p.link.r.missing.has(i * RING / 8 - 1) && p.link.r.missing.len() as u64 >= RING / 8);
            p.poll();
        }
    }

    #[test]
    fn leaps_do_not_raise_the_rate() {
        let mut p = Peer::new();
        for i in 0..100 {
            p.t += 0.05;
            p.source(i * 5000);
            p.policy(i * 5000 + 5000, 0, 0.1);
        }
        assert!(p.link.r.rate < 100.0, "{}", p.link.r.rate);
        // 丢三成时，仍等于编号增加的速率。
        let mut p = Peer::new();
        for i in 0..100_000 {
            p.t += 1e-4;
            if i % 10 >= 3 {
                p.source(i);
            }
            if i % 500 == 0 {
                p.policy(i + 1, 0, 0.1);
            }
        }
        assert!((p.link.r.rate - 1e4).abs() < 100.0, "{}", p.link.r.rate);
    }

    #[test]
    fn lost_ranges_are_asked_in_turn() {
        let mut p = Peer::new();
        let end = RING / 2 + RING / 4;
        p.policy(RING / 2, 0, 10.0);
        p.t += 0.1;
        p.policy(end, 0, 10.0);
        p.poll();
        let mut left: std::collections::BTreeSet<u64> = p.link.r.missing.iter().collect();
        assert!(left.len() as u64 == end);
        for _ in 0..end / REACH + 1 {
            p.t += 0.007;
            p.other(&[PROBE]);
            p.poll();
            let asks: Vec<_> = p.out.0.iter().filter(|m| m[0] == NACK).collect();
            assert!((1..=2).contains(&asks.len()), "{}", asks.len());
            for m in asks {
                for (i, b) in m[8..].iter().take(u16::from_be_bytes([m[6], m[7]]) as usize).enumerate() {
                    for j in (0..8).filter(|j| b >> j & 1 != 0) {
                        left.remove(&(be40(&m[1..]) + (i * 8 + j) as u64));
                    }
                }
            }
        }
        assert!(left.is_empty(), "{} 个没有请求到", left.len());
        // 都请求过了，又没有新的包：不必每两毫秒醒一次；时延报得再长，也只留十秒。
        p.t += 0.01;
        p.poll();
        assert!(p.poll() > p.t + 1.0);
        p.t += 10.1;
        p.poll();
        assert!(p.link.r.missing.is_empty());
    }

    #[test]
    fn arrivals_are_bounded() {
        let mut p = Peer::new();
        let mut rng = wwg_base::Rng(3);
        for i in 0..200_000 {
            p.pn += 1; // 每隔一个编号，都不相连
            p.other(&[PROBE]);
            if rng.below(4000) == 0 {
                p.t += 0.007;
                p.poll();
            }
            let r = &p.link.r;
            assert!(r.recent.len() <= RECENT && r.recent.len() == r.marks.iter().sum::<usize>() + r.added, "{i}");
        }
        // 一条路径都没有时，不留记录，也不反复醒来。
        p.link.remove_path(p.t, 0);
        p.other(&[PROBE]);
        p.t += 0.007;
        assert!(p.poll() > p.t);
        assert!(p.link.r.recent.is_empty() && p.link.r.fresh == 0);
    }

    #[test]
    fn links_share_one_budget() {
        let mut all: Vec<Peer> = (0..5).map(|_| Peer::new()).collect();
        let n = POOL as u64 * 6 / 10;
        all.iter_mut().for_each(|p| p.policy(0, 0, 10.0));
        // 都缺第一个包，后面的只能留着等它。
        for i in 1..n {
            for p in &mut all {
                p.t += 2e-5;
                p.source(i);
                if i % 256 == 0 {
                    p.poll();
                }
            }
        }
        for p in &mut all {
            p.poll();
        }
        assert!(HELD.with_borrow(|x| x.0 <= POOL + 5 * 256 && x.1.len() == 5));
        assert!(pool_bytes() < (POOL * 5 / 4 + 10 * 256) * 1700 + (4 << 20), "{}", pool_bytes());
        // 让出来的已经提前交付，没有丢。
        for p in &mut all {
            assert!(p.app.0 > 0 && p.link.r.st.over > 0);
            p.t += 100.0;
            p.poll();
            assert_eq!(p.app.0, n - 1);
        }
        drop(all);
        assert!(HELD.with_borrow(|x| x.0 == 0 && x.1.is_empty()));
    }

    /// 一条链路故意占满，再也不动：让的应当是它，正常的链路照常等到重传。
    #[test]
    fn hoarder_yields_first() {
        let mut idle: Vec<Peer> = (0..30).map(|_| Peer::new()).collect();
        for p in &mut idle {
            p.source(0);
            p.poll();
        }
        let mut bad = Peer::new();
        bad.policy(0, 32, 10.0);
        for i in 1..RING - 8192 {
            bad.t += 2e-6;
            bad.source(i);
            if i % 256 == 0 {
                bad.poll();
            }
        }
        // 单独一条也占不满内存。
        assert!(bad.link.r.held() <= POOL + 256 && pool_bytes() < (POOL + 1024) * 1700 + (4 << 20), "{}", pool_bytes());
        // 正常的：每秒 4 万个包，每 0.1 秒丢一个，0.32 秒后重传才到。它留的包比平均多，但比前一条少。
        let step = if wwg_base::SMALL { 4 } else { 20 };
        let mut good = Peer::new();
        good.policy(0, 0, 0.3);
        let (mut sid, mut lost) = (0, VecDeque::new());
        for tick in 0..6000 {
            good.t += 0.0005;
            for _ in 0..step {
                if sid % (200 * step) == 100 {
                    lost.push_back((good.t + 0.32, sid));
                } else {
                    good.source(sid);
                }
                sid += 1;
            }
            while let Some((_, s)) = lost.pop_front_if(|x| x.0 <= good.t) {
                assert!(good.app.0 <= s, "第 {s} 个没有等到重传就被越过");
                let mut m = vec![RTX];
                m.extend_from_slice(&(s as u32).to_be_bytes()[1..]);
                m.extend_from_slice(&[0x90, 1]);
                good.other(&m);
            }
            good.poll();
            if tick % 40 == 0 {
                bad.poll();
            }
        }
        assert!(good.link.r.st.refetched > 25 && good.link.r.st.gone == 0);
    }
}
