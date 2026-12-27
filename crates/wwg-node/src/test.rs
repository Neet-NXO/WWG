//! `wwg test`：量一条链路的时延、丢包、纠错后丢包、冗余、路径 MTU 和速率。
//!
//! 依次进行：空载 2 秒测往返；本机发、对端收；对端发、本机收。满载时一直发 PING，得到有负载时的往返。
//! 从控制台来的测速还要每 250 毫秒取一次样，见 [`Test::sampled`]。
//! 负载走与正常流量完全相同的路：分队列、流控、纠错、重传都算在内；接收端计数后丢弃，不经过网卡。
use crate::chan::Chan;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use wwg_base::{Buf, random_u64};
use wwg_carrier::Kind;
use wwg_control::Carrier;
use wwg_control::live::{self, LinkState, Outcome, PathState, Sample};
use wwg_link::Stats;
use wwg_proto::wire::{self, Control};

/// 每个负载帧的长度，等于满长的内层包。
const FRAME: usize = 1400;
const IDLE: f64 = 2.0;
/// 停发之后，等在途的包和补包都到齐。
const SETTLE: f64 = 1.0;
const GAP: f64 = 0.05;
/// 取样的间隔。
const EVERY: f64 = 0.25;
/// 只要计数，见 [`brief`]。
pub const BRIEF: u32 = 2;

#[derive(Clone, Copy, PartialEq, Debug)]
enum Phase {
    Idle,
    Up,
    Down,
    Done,
}

/// 往返时延，毫秒。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Delay {
    pub min: f64,
    pub mean: f64,
    pub p99: f64,
    /// 相邻两次之差的平均。
    pub jitter: f64,
    pub sent: usize,
    pub lost: usize,
}
/// 一个方向的结果。比例都以源包个数为分母。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Way {
    /// 收到的负载，Mbps。
    pub rate: f64,
    /// 链路丢包、纠错后仍缺的、重传后仍缺的，百分比。
    pub loss: f64,
    pub after_fec: f64,
    pub residual: f64,
    /// 修复包、重传包占源包的百分比。
    pub repair: f64,
    pub rtx: f64,
    /// 本机排队时主动丢弃的，百分比。
    pub dropped: f64,
    pub delay: Delay,
    pub paths: usize,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Report {
    pub idle: Delay,
    pub up: Option<Way>,
    pub down: Option<Way>,
    /// 路径的详细情况，见 [`snapshot`]。
    pub link: Value,
    /// 测的过程，要求了才有。
    #[serde(skip)]
    pub samples: Vec<Sample>,
}
impl Report {
    /// 控制台要的那些。
    pub fn outcome(&self) -> Outcome {
        let first = &self.link["paths"][0];
        let delay = |d: &Delay| (d.sent > d.lost).then_some(live::Delay { min: d.min, mean: d.mean, p99: d.p99, jitter: d.jitter });
        let way = |w: &Way| live::Way {
            rate: w.rate,
            loss: w.loss,
            after_fec: w.after_fec,
            residual: w.residual,
            repair: w.repair,
            rtx: w.rtx,
            dropped: w.dropped,
            delay: delay(&w.delay),
        };
        Outcome {
            kind: first["kind"].as_str().and_then(|k| k.parse().ok()),
            carriers: [&self.up, &self.down].into_iter().flatten().map(|w| w.paths).max().unwrap_or(0) as u32,
            relayed: first["relay"] == true,
            idle: delay(&self.idle),
            up: self.up.as_ref().map(way),
            down: self.down.as_ref().map(way),
        }
    }
}

/// 发起方的状态。
pub struct Test {
    phase: Phase,
    since: f64,
    secs: u16,
    kbps: u32,
    up: bool,
    down: bool,
    ping: f64,
    sent: Vec<(u64, f64)>,
    rtts: Vec<f64>,
    pings: usize,
    /// 本阶段开始时两端的计数。
    mine: Stats,
    theirs: Option<Value>,
    last: Option<Value>,
    asked: f64,
    load: u64,
    live: (f64, u64),
    /// 取样：下一次的时刻、上一次的计数、算过的往返有几个。
    fine: Option<f64>,
    mark: Option<Mark>,
    heard: usize,
    /// 已经请对方开始发几次。
    begun: u32,
    pub rate: f64,
    pub report: Report,
    pub done: bool,
    pub gen_: Gen,
}
/// 发负载的状态。被测的一方也用它。
#[derive(Default)]
pub struct Gen {
    until: f64,
    /// 字节每秒，0 为不限。
    rate: f64,
    from: f64,
    bytes: f64,
}

/// 某一刻收的一方的计数：时刻（秒）、负载字节、应收、丢失、最终没到。
#[derive(Clone, Copy)]
struct Mark {
    at: f64,
    count: [f64; 4],
}
impl Mark {
    /// 从上一次到这一次，每秒收到多少 Mbps，以及两种丢包的百分比。
    fn since(&self, old: &Mark) -> [Option<f64>; 3] {
        let [bytes, expected, missed, gone] = sub(self.count, old.count);
        let pc = |a: f64| (expected > 0.0).then(|| r2(100.0 * a.clamp(0.0, expected) / expected));
        [Some(r2(bytes.max(0.0) * 8e-6 / (self.at - old.at))), pc(missed), pc(gone)]
    }
}

/// 换过几次地址后会留下许多已停用的通路。先列在用的，其中主用的在最前，再列备用的。
fn list(c: &Chan) -> impl Iterator<Item = (&crate::chan::Route, wwg_link::PathStats)> {
    let mut all: Vec<_> = c.link.order().iter().filter_map(|&i| Some((c.routes.get(i as usize)?.as_ref()?, c.link.path_stats(i)?))).collect();
    all.sort_by_key(|(_, p)| (p.dead, !p.active));
    all.into_iter().take(live::PATHS)
}
fn cipher(c: &Chan) -> Option<String> {
    c.sessions.last().map(|x| format!("{:?}", x.0.cipher).to_lowercase())
}
/// 报给控制台的情况。relay 说出一条电路经过的中继。
pub fn state(c: &Chan, up: bool, relay: impl Fn(u32) -> String) -> LinkState {
    let s = c.link.stats();
    let ms = |x: f64| r2(x * 1e3);
    let paths = list(c).map(|(r, p)| PathState {
        kind: match r.kind {
            Kind::Udp => Carrier::Udp,
            Kind::Tcp => Carrier::Tcp,
            Kind::Tls => Carrier::Tls,
            Kind::Raw => Carrier::Raw,
        },
        relay: (r.via.circuit != 0).then(|| relay(r.via.circuit)),
        mtu: r.pmtu,
        active: p.active,
        dead: p.dead,
        rtt_ms: ms(p.srtt),
        min_ms: ms(p.min_rtt),
        mbps: r2(p.rate * 8e-6),
    });
    let paths: Vec<PathState> = paths.collect();
    LinkState {
        up,
        inner_tx: s.inner_tx,
        inner_rx: s.inner_rx,
        wire_tx: s.wire_tx,
        source: s.sent_source,
        repair: s.sent_repair,
        rtx: s.sent_rtx,
        expected: s.expected,
        missed: s.missed,
        fixed: s.fixed,
        refetched: s.refetched,
        gone: s.gone,
        fec: s.fec,
        srtt_ms: ms(s.srtt),
        min_ms: ms(s.min_rtt),
        mbps: r2(s.capacity * 8e-6),
        mtu: paths.first().map_or(0, |p| p.mtu),
        count: s.active as u32,
        cipher: cipher(c).unwrap_or_default(),
        paths,
    }
}
/// 测速时对端来要的计数。取样时每秒要几次，慢的线路上不能占太多。
pub fn brief(t: f64, c: &Chan) -> Value {
    let s = c.link.stats();
    json!({
        "ms": (t * 1e3) as u64, "load": c.load.bytes, "active": s.active, "source": s.sent_source, "repair": s.sent_repair, "rtx": s.sent_rtx,
        "dropped": s.dropped, "expected": s.expected, "missed": s.missed, "fixed": s.fixed, "refetched": s.refetched, "gone": s.gone,
    })
}

pub fn snapshot(c: &Chan) -> Value {
    let s = c.link.stats();
    let paths: Vec<Value> = list(c)
        .map(|(r, p)| {
            let kind = format!("{:?}", r.kind).to_lowercase();
            json!({
                "kind": kind, "relay": r.via.circuit != 0, "to": if r.via.circuit == 0 { r.via.to.to_string() } else { String::new() },
                "mtu": r.pmtu, "inner": r.mtu(), "active": p.active, "dead": p.dead,
                "rtt_ms": r2(p.srtt * 1e3), "min_ms": r2(p.min_rtt * 1e3), "mbps": r2(p.rate * 8e-6),
            })
        })
        .collect();
    json!({
        "source": s.sent_source, "repair": s.sent_repair, "rtx": s.sent_rtx, "sent": s.sent, "lost": s.lost,
        "wire_tx": s.wire_tx, "inner_tx": s.inner_tx, "inner_rx": s.inner_rx, "dropped": s.dropped,
        "expected": s.expected, "missed": s.missed, "fixed": s.fixed, "refetched": s.refetched, "gone": s.gone,
        "fec": s.fec, "rho": r2(s.rho * 100.0), "srtt_ms": r2(s.srtt * 1e3), "min_ms": r2(s.min_rtt * 1e3),
        "mbps": r2(s.capacity * 8e-6), "active": s.active, "ready": s.ready, "count": c.iter().count(),
        "load": c.load.bytes, "cipher": cipher(c), "paths": paths,
    })
}
/// 小数点后两位。
fn r2(x: f64) -> f64 {
    if x.is_finite() { (x * 100.0).round() / 100.0 } else { 0.0 }
}

/// 经中继时，应对端要求发送的负载不超过这么多，kbps。
pub const RELAYED: u32 = 20_000;

/// 对端最多能要求本机发多久的负载：每十分钟约五分钟，免得成员拿别人当流量来源。
pub struct Allowance {
    left: f64,
    at: f64,
}
impl Default for Allowance {
    fn default() -> Self {
        Allowance { left: 300.0, at: 0.0 }
    }
}
impl Allowance {
    pub fn take(&mut self, t: f64, secs: f64) -> f64 {
        (self.left, self.at) = ((self.left + 0.5 * (t - self.at)).min(300.0), t);
        let n = secs.min(self.left);
        self.left -= n;
        n
    }
}

/// 对端要求本机发 secs 秒的负载；0 为停下。
pub fn on_request(t: f64, c: &mut Chan, secs: f64, kbps: u32) {
    c.serving = (secs > 0.0).then(|| Box::new(Gen { until: t + secs, rate: kbps as f64 * 125.0, from: t, bytes: 0.0 }));
}

/// 半路停下的一方请对端不要再发。这个包也可能丢，之后还收到负载就再请一次，最多十次。
#[derive(Default)]
pub struct Halt {
    next: f64,
    seen: u64,
    tries: u32,
}
impl Halt {
    /// 已经请过一次，但那个包丢了。
    #[cfg(test)]
    pub fn lost() -> Halt {
        Halt { tries: 1, ..Default::default() }
    }
    /// 返回下次要看的时刻；不用再看时为 None。
    fn poll(&mut self, t: f64, c: &mut wwg_link::Link, load: u64) -> Option<f64> {
        if t < self.next {
            return Some(self.next);
        }
        if self.tries == 10 || (self.tries > 0 && load == self.seen) {
            return None;
        }
        if let Some(b) = (Control::Test { start: false, dir: 1, secs: 0, kbps: 0 }).encode() {
            c.control(None, &b);
        }
        // 等在途的到齐再看。
        *self = Halt { next: t + (2.0 * c.srtt()).max(0.1), seen: load, tries: self.tries + 1 };
        Some(self.next)
    }
}

impl Gen {
    /// 补足队列。队列只要够链路连续发送即可，再多只会增加时延。
    fn feed(&mut self, t: f64, c: &mut wwg_link::Link) -> bool {
        if t >= self.until {
            return false;
        }
        let room = (0.02 * c.stats().capacity).max(6e4) as usize;
        let mut b = [0u8; FRAME];
        b[0] = wire::LOAD;
        let slot = c.slot(&b);
        for _ in 0..512 {
            if c.queued() > room || (self.rate > 0.0 && self.bytes > self.rate * (t - self.from + 0.002)) {
                break;
            }
            let n = FRAME.min(c.mtu());
            let mut x = Buf::new();
            x.extend_from_slice(&(n as u16).to_be_bytes());
            x.extend_from_slice(&b[..n]);
            c.push(t, slot, x);
            self.bytes += n as f64;
        }
        true
    }
}

impl Test {
    pub fn new(t: f64, c: &Chan, secs: u16, kbps: u32, up: bool, down: bool) -> Test {
        Test {
            phase: Phase::Idle,
            since: t,
            secs,
            kbps,
            up,
            down,
            ping: t,
            sent: vec![],
            rtts: vec![],
            pings: 0,
            mine: c.link.stats(),
            theirs: None,
            last: None,
            asked: 0.0,
            load: c.load.bytes,
            live: (t, 0),
            fine: None,
            mark: None,
            heard: 0,
            begun: 0,
            rate: 0.0,
            report: Report::default(),
            done: false,
            gen_: Gen::default(),
        }
    }
    /// 每 250 毫秒取一次样，放在 `report.samples` 里。
    pub fn sampled(mut self) -> Test {
        self.fine = Some(self.since + EVERY);
        self
    }
    /// 有了新的计数。before 为空时只当作起点。
    fn sample(&mut self, t: f64, phase: live::Phase, new: Option<Mark>) {
        let old = self.mark;
        self.mark = new.or(old);
        let [mbps, loss, residual] = match (new, old) {
            (Some(n), Some(o)) if n.at > o.at + 0.05 => n.since(&o),
            (Some(_), _) => return,
            _ => [None; 3],
        };
        let news = &self.rtts[self.heard.min(self.rtts.len())..];
        let rtt_ms = (!news.is_empty()).then(|| r2(news.iter().sum::<f64>() / news.len() as f64));
        self.heard = self.rtts.len();
        self.report.samples.push(Sample { phase, t: ((t - self.since) * 1e3) as u32, mbps, rtt_ms, loss, residual });
    }
    pub fn phase(&self) -> &'static str {
        match self.phase {
            Phase::Idle => "idle",
            Phase::Up => "up",
            Phase::Down => "down",
            Phase::Done => "done",
        }
    }
    pub fn on_pong(&mut self, t: f64, token: u64, spent: f64) {
        if let Some(i) = self.sent.iter().position(|x| x.0 == token) {
            let x = self.sent.swap_remove(i);
            self.rtts.push((t - x.1 - spent) * 1e3);
        }
    }
    pub fn on_stats(&mut self, t: f64, json: &[u8]) {
        let Ok(v) = serde_json::from_slice::<Value>(json) else { return };
        if self.fine.is_some() && self.phase == Phase::Up && t - self.since < self.secs as f64 + EVERY {
            // 两次应答在路上花的时间不同，有对端的时刻就以它为准。
            let at = v["ms"].as_f64().map_or(t, |ms| ms * 1e-3);
            self.sample(t, live::Phase::Up, Some(Mark { at, count: pick(&Some(v.clone()), ["load", "expected", "missed", "gone"]) }));
        }
        if self.theirs.is_none() {
            self.theirs = Some(v.clone());
        }
        self.last = Some(v);
    }
    fn delay(&mut self) -> Delay {
        let r = std::mem::take(&mut self.rtts);
        let n = r.len().max(1) as f64;
        let mut sorted = r.clone();
        sorted.sort_by(f64::total_cmp);
        let jitter = r.windows(2).map(|w| (w[1] - w[0]).abs()).sum::<f64>() / (n - 1.0).max(1.0);
        let d = Delay {
            min: r2(sorted.first().copied().unwrap_or(0.0)),
            mean: r2(r.iter().sum::<f64>() / n),
            p99: r2(sorted.get(sorted.len() * 99 / 100).copied().unwrap_or(0.0)),
            jitter: r2(jitter),
            sent: self.pings,
            lost: self.sent.len(),
        };
        self.sent.clear();
        (self.pings, self.heard) = (0, 0);
        d
    }
}

/// 一段时间内两次计数之差算出的结果。tx 是发送端的，rx 是接收端的。
fn way(tx: [f64; 4], rx: [f64; 4], bytes: f64, secs: f64, delay: Delay, paths: usize) -> Way {
    let [source, repair, rtx, dropped] = tx;
    let [expected, missed, fixed, refetched] = rx;
    let pc = |a: f64, b: f64| r2(100.0 * a.max(0.0) / b.max(1.0));
    Way {
        rate: r2(bytes * 8e-6 / secs),
        loss: pc(missed, expected),
        after_fec: pc(missed - fixed, expected),
        residual: pc(missed - fixed - refetched, expected),
        repair: pc(repair, source),
        rtx: pc(rtx, source),
        dropped: pc(dropped, source + dropped),
        delay,
        paths,
    }
}
fn sent(s: &Stats) -> [f64; 4] {
    [s.sent_source as f64, s.sent_repair as f64, s.sent_rtx as f64, s.dropped as f64]
}
fn got(s: &Stats) -> [f64; 4] {
    [s.expected as f64, s.missed as f64, s.fixed as f64, s.refetched as f64]
}
fn pick(v: &Option<Value>, names: [&str; 4]) -> [f64; 4] {
    names.map(|n| v.as_ref().and_then(|v| v[n].as_f64()).unwrap_or(0.0))
}
fn sub(a: [f64; 4], b: [f64; 4]) -> [f64; 4] {
    std::array::from_fn(|i| a[i] - b[i])
}

/// 推进测试和负载。返回下次需要的时刻；没有测试时为 None。
pub fn poll(t: f64, c: &mut Chan) -> Option<f64> {
    let mut wake = None;
    if let Some(g) = &mut c.serving {
        if g.feed(t, &mut c.link) {
            wake = Some(t + 0.001);
        } else {
            c.serving = None;
        }
    }
    if let Some(h) = &mut c.halt {
        match h.poll(t, &mut c.link, c.load.bytes) {
            Some(at) => wake = Some(wake.map_or(at, |w: f64| w.min(at))),
            None => c.halt = None,
        }
    }
    let Some(mut x) = c.test.take() else { return wake };
    if x.phase == Phase::Done {
        c.test = Some(x);
        return wake;
    }
    let secs = x.secs as f64;
    if t >= x.ping {
        // 一直发 PING：没有回音的，1 秒之后才算丢。
        x.ping = t + GAP;
        let token = random_u64();
        x.sent.push((token, t));
        x.pings += 1;
        if let Some(b) = (Control::Ping { token, flags: 0, extra: 0 }).encode() {
            c.link.control(None, &b);
        }
    }
    let ask = |c: &mut Chan| {
        if let Some(b) = (Control::StatsReq { token: BRIEF }).encode() {
            c.link.control(None, &b);
        }
    };
    let next = |x: &mut Test, c: &Chan, phase: Phase| {
        (x.phase, x.since, x.asked, x.theirs, x.last) = (phase, t, 0.0, None, None);
        (x.mine, x.load, x.live) = (c.link.stats(), c.load.bytes, (t, 0));
        (x.mark, x.heard, x.fine) = (None, 0, x.fine.map(|_| t));
    };
    let at = t - x.since;
    let end = if x.phase == Phase::Idle { IDLE } else { secs };
    // 阶段开始和结束时各要一次对端的计数，丢了就再要。
    if (x.theirs.is_none() || at > end + 0.6 * SETTLE) && t - x.asked > 0.3 {
        x.asked = t;
        ask(c);
    }
    // 请对方开始发的那一个包也可能丢了。
    if x.phase == Phase::Down && c.load.bytes == x.load && x.begun <= 3 && at > 0.5 * x.begun as f64 {
        x.begun += 1;
        begin(c, x.secs, x.kbps);
    }
    if x.fine.is_some_and(|f| t >= f) && at < end + 0.05 {
        x.fine = Some(t + EVERY);
        match x.phase {
            Phase::Idle => x.sample(t, live::Phase::Idle, None),
            Phase::Down => {
                let s = c.link.stats();
                x.sample(t, live::Phase::Down, Some(Mark { at: t, count: [c.load.bytes, s.expected, s.missed, s.gone].map(|x| x as f64) }));
            }
            // 收到多少由对端说。
            _ if x.theirs.is_some() => ask(c),
            _ => {}
        }
    }
    if t - x.live.0 > 0.5 && x.phase != Phase::Idle {
        let n = if x.phase == Phase::Down { c.load.bytes - x.load } else { c.link.stats().inner_tx - x.mine.inner_tx };
        x.rate = r2((n - x.live.1.min(n)) as f64 * 8e-6 / (t - x.live.0));
        x.live = (t, n);
    }
    match x.phase {
        Phase::Idle if at >= IDLE + 0.5 => {
            x.report.idle = x.delay();
            let phase = if x.up {
                Phase::Up
            } else if x.down {
                Phase::Down
            } else {
                Phase::Done
            };
            next(&mut x, c, phase);
            x.gen_ = Gen { until: if phase == Phase::Up { t + secs } else { 0.0 }, rate: x.kbps as f64 * 125.0, from: t, bytes: 0.0 };
        }
        Phase::Up => {
            x.gen_.feed(t, &mut c.link);
            if at >= secs + SETTLE {
                let now = c.link.stats();
                let names = ["expected", "missed", "fixed", "refetched"];
                let load = pick(&x.last, ["load"; 4])[0] - pick(&x.theirs, ["load"; 4])[0];
                let d = x.delay();
                x.report.up = Some(way(sub(sent(&now), sent(&x.mine)), sub(pick(&x.last, names), pick(&x.theirs, names)), load, secs, d, now.active));
                let phase = if x.down { Phase::Down } else { Phase::Done };
                next(&mut x, c, phase);
            }
        }
        Phase::Down if at >= secs + SETTLE => {
            let now = c.link.stats();
            let names = ["source", "repair", "rtx", "dropped"];
            let load = (c.load.bytes - x.load) as f64;
            let paths = pick(&x.last, ["active"; 4])[0] as usize;
            let d = x.delay();
            x.report.down = Some(way(sub(pick(&x.last, names), pick(&x.theirs, names)), sub(got(&now), got(&x.mine)), load, secs, d, paths));
            next(&mut x, c, Phase::Done);
        }
        _ => {}
    }
    if x.phase == Phase::Done {
        x.done = true;
        x.report.link = snapshot(c);
    }
    c.test = Some(x);
    Some(t + 0.001)
}
fn begin(c: &mut Chan, secs: u16, kbps: u32) {
    c.halt = None;
    if let Some(b) = (Control::Test { start: true, dir: 1, secs, kbps }).encode() {
        c.link.control(None, &b);
    }
}
