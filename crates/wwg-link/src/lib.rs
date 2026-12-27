//! 传输引擎：一条 [`Link`] 对应一个对端。
//!
//! 入口按流分队列（flows），每条承载各有一个流控（tide），承载数自动增减（ladder），
//! 丢包由修复包和重传补回，接收端按序交付（recv）。不做 I/O、不读时钟；线格式见 docs/design.md 第 3 节。
mod flows;
mod inner;
mod ladder;
mod path;
mod recv;
mod send;
mod seq;
#[cfg(test)]
mod tests;
mod tide;

pub use flows::Flows;
pub use inner::frame_len;
pub use path::PathConf;

use recv::Receiver;
use send::Sender;
use std::rc::Rc;
use wwg_base::Buf;

/// 满长包在外层链路上的字节数。流控里只用来在字节和包数之间折算，不必精确。
pub(crate) const PKT: f64 = 1472.0;
/// 最多保留多少个源包的状态。
pub(crate) const RING: u64 = 1 << if wwg_base::SMALL { 15 } else { 17 };

pub const FEEDBACK: u8 = 0x50;
pub const NACK: u8 = 0x51;
pub const POLICY: u8 = 0x52;
/// 试探承载还通不通的填充包，对端只需确认。
pub const PROBE: u8 = 0x5E;
pub const REPAIR: u8 = 0x30;
pub const RTX: u8 = 0xA0;

/// 引擎要发包时调用。
pub trait Outlet {
    /// 加密并排进发送批次。发不出去就当作丢包，不必告诉引擎。
    fn send(&mut self, path: u16, class: u8, pn: u64, body: &[u8]);
    /// 这条路径现在能不能再收；TCP、TLS 积压时为 false。
    fn room(&self, _path: u16) -> bool {
        true
    }
}

/// 引擎向上交付时调用。
pub trait Sink {
    /// 一个内层帧。window 不为 None 时，交给本机之前先把 TCP 接收窗口字段改成它。
    fn deliver(&mut self, frame: &[u8], window: Option<u16>);
    /// 引擎自己不处理的控制帧。
    fn control(&mut self, path: u16, body: &[u8]);
}

/// 上层每轮提供的情况。
#[derive(Clone, Copy, Debug)]
pub struct Env {
    /// 此刻之前到达的包都已经交给引擎。晚于它的缺包可能只是还没读到，不算丢。
    pub seen: f64,
    /// 本线程的占用率，0 到 1，平滑过的。
    pub busy: f64,
    /// 读当前时刻，只用来限制每次解码的时间。
    pub clock: fn() -> f64,
}

/// 可调参数。默认值都经过实测，见规范第 8 到 10 章；改动前先跑 tests/bench 里的回归检查。
#[derive(Clone, Debug)]
pub struct Tuning {
    /// 是否允许 FEC；允许时按丢包率自动开关。
    pub fec: bool,
    /// 承载数上限，1 为不增加。
    pub max_paths: usize,
    /// 接收端等待缺包的时间，单位往返时延。
    pub hold: f64,
    /// 入口排队目标，单位为不排队时的往返时延。
    pub aqm: f64,
    /// 内层不理会丢包（例如 BBR）时放宽到的目标，单位同上。
    pub stiff: f64,
    /// 入口排队硬上限，单位同上。
    pub late: f64,
    /// 靠收窄内层接收窗口，把常驻排队压到往返的几分之几；0 为不调。
    pub goal: f64,
    /// 在途上限，单位 BDP：单承载启动、单承载平时、多承载启动、多承载平时。
    pub cap: [f64; 4],
    /// 同一条承载最多连发的源包数，合成一次系统调用。
    pub run: u32,
    /// 对端解码落后多少秒算过载。
    pub lag: f64,
    /// 对端过载时，总发送速率降到近期的几成。
    pub cut: f64,
    /// 去抖缓冲上限，单位往返时延；只用于多承载。
    pub jitter: f64,
    /// 空闲时保留的承载总带宽，字节每秒。
    pub keep: f64,
    /// 测试用：每隔这么多秒把一半承载停用再启用，0 为不做。
    pub flap: f64,
}
impl Default for Tuning {
    fn default() -> Self {
        Tuning {
            fec: true,
            max_paths: if wwg_base::SMALL { 32 } else { 256 },
            hold: 1.6,
            aqm: 0.45,
            stiff: 2.5,
            late: 5.0,
            goal: 0.1,
            cap: [2.5, 1.3, 1.5, 1.0],
            run: 8,
            lag: 0.015,
            cut: 0.9,
            jitter: 0.15,
            keep: 4e6,
            flap: 0.0,
        }
    }
}
impl Tuning {
    /// 按名称修改一项，供测速脚本使用。
    pub fn set(&mut self, name: &str, v: f64) -> bool {
        match name {
            "fec" => self.fec = v > 0.0,
            "paths" => self.max_paths = v.max(1.0) as usize,
            "hold" => self.hold = v,
            "aqm" => self.aqm = v,
            "stiff" => self.stiff = v,
            "late" => self.late = v,
            "goal" => self.goal = v,
            "cap0" => self.cap[0] = v,
            "kcap" => self.cap[1] = v,
            "cap1" => self.cap[2] = v,
            "kmany" => self.cap[3] = v,
            "run" => self.run = v as u32,
            "lag" => self.lag = v * 1e-3,
            "cut" => self.cut = v,
            "jmax" => self.jitter = v,
            "keep" => self.keep = v * 125e3,
            "flap" => self.flap = v,
            _ => return false,
        }
        true
    }
}

/// 累计计数与当前状态，供 status、test 和测速使用。
#[derive(Clone, Debug, Default)]
pub struct Stats {
    /// 发出的源包、修复包、重传包、全部计入流控的包，以及其中丢失的。
    pub sent_source: u64,
    pub sent_repair: u64,
    pub sent_rtx: u64,
    pub sent: u64,
    pub lost: u64,
    /// 线上总字节与内层净荷字节（发送方向）。
    pub wire_tx: u64,
    pub inner_tx: u64,
    pub inner_rx: u64,
    /// 入口丢弃（排队超时、超出上限）。
    pub dropped: u64,
    /// 收到的源包应有多少个、第一次没收到的、修复包补回的、重传补回的、最终没补回的。
    pub expected: u64,
    pub missed: u64,
    pub fixed: u64,
    pub refetched: u64,
    pub gone: u64,
    /// 收到的修复包，其中有用的。
    pub repairs: u64,
    pub useful: u64,
    /// 接收端触到资源上限的次数：放弃的方程、丢掉的到达记录、提前交付。冗余暂时不够时会有一些方程，其余正常时没有。
    pub over: u64,
    pub failovers: u64,
    pub fec: bool,
    pub rho: f64,
    pub window: usize,
    pub stride: usize,
    /// 还没有得到确认的字节数，不含中断的路径。
    pub inflight: f64,
    /// 平滑往返、不排队时的往返，秒。
    pub srtt: f64,
    pub min_rtt: f64,
    /// 估计带宽（各启用承载之和），字节每秒。
    pub capacity: f64,
    /// 线路丢包底噪。
    pub floor: f64,
    /// 启用的、可用的、想要的承载数。
    pub active: usize,
    pub ready: usize,
    pub want: usize,
    pub queued: usize,
    /// 平均排队时间：入口、链路、接收端等待，累计秒数与包数。
    pub wait_in: (f64, f64),
    pub wait_link: (f64, f64),
    pub wait_out: (f64, f64),
}

/// 一条承载的当前状态。
#[derive(Clone, Debug, Default)]
pub struct PathStats {
    pub active: bool,
    pub dead: bool,
    pub srtt: f64,
    pub min_rtt: f64,
    pub queue: f64,
    pub rate: f64,
    pub floor: f64,
    pub startup: bool,
    pub inflight: f64,
    /// 最近一次得到确认的时刻；空闲之后重新开始发包时，也从那一刻重新计。
    pub heard: f64,
    /// 最近一次得到确认的时刻。
    pub proof: f64,
    /// 何时失效；没有失效时为无穷大。
    pub died: f64,
    /// 最近一次从它收到包的时刻。
    pub last_rx: f64,
    /// 大包接连丢失：路径 MTU 可能变小了。
    pub hole: bool,
}

pub struct Link {
    s: Sender,
    r: Receiver,
}

impl Link {
    pub fn new(now: f64, tuning: Rc<Tuning>, seed: u64) -> Link {
        Link { s: Sender::new(now, tuning.clone(), seed), r: Receiver::new(now, tuning) }
    }

    /// 加入一条已经验证可用的路径。编号会重复使用。
    pub fn add_path(&mut self, now: f64, conf: PathConf) -> u16 {
        self.s.add_path(now, conf)
    }
    /// 移除路径，上面还没确认的包立即改走其他路径。
    pub fn remove_path(&mut self, now: f64, id: u16) {
        self.s.remove_path(now, id);
    }
    /// 对端在这个地址上答复过本机随机选的令牌，不再限制发往它的数据量。
    pub fn prove(&mut self, id: u16) {
        self.s.prove(id);
    }
    /// 路径的地址还没有得到证明，见 [`PathConf::proven`]。
    pub fn on_trial(&self, id: u16) -> bool {
        self.s.on_trial(id)
    }
    /// 修改内层帧上限（路径 MTU 变化）。
    pub fn set_path_mtu(&mut self, id: u16, mtu: usize) {
        self.s.set_mtu(id, mtu);
    }
    /// 所有启用承载都放得下的内层帧长度。
    pub fn mtu(&self) -> usize {
        self.s.mtu()
    }
    /// 系统报告网络变化，或对端换了地址：旧的时延和带宽不再可信。
    pub fn reset_path(&mut self, now: f64, id: u16) {
        self.s.reset_path(now, id);
    }
    /// 断定现有的路径全都不通了：未确认的包留着，等有了新的路径、或者哪条重新有回音，就立即补发。
    /// 只有一条路径，或者没有流量时，链路自己判断不出来，由上层决定。
    pub fn cut(&mut self, now: f64) {
        self.s.cut(now);
    }
    /// 对方的地址变了，这一条多半已经不通。其余照常；它还通的话，一个往返后就会恢复。
    pub fn suspect(&mut self, now: f64, id: u16) {
        self.s.suspect(now, id);
    }

    /// 中断的路径可能又通了，马上试探，不等间隔。
    pub fn retry(&mut self, id: u16) {
        self.s.retry(id);
    }

    /// 登记即将进入隧道的包，返回所属队列；可以是还没切开的大包，切开后的每一段都用同一个队列。
    pub fn slot(&mut self, pkt: &[u8]) -> usize {
        self.s.queue.slot(pkt)
    }
    pub fn push(&mut self, now: f64, slot: usize, sym: Buf) {
        self.s.push(now, slot, sym);
    }
    /// 入口还在排队的字节数。
    pub fn queued(&self) -> usize {
        self.s.queue.bytes
    }
    /// 排队一个控制帧，下次 poll 时发出；path 为 None 时走时延最低的承载。
    pub fn control(&mut self, path: Option<u16>, body: &[u8]) {
        self.s.control(path, body);
    }

    /// 下一个要用的包号，按 class 分开；握手时据此告诉对方从哪个纪元开始。
    pub fn next_pn(&self, class: u8) -> u64 {
        self.s.next_pn(class)
    }
    /// 取一个 class 1 的包号，供上层自己加密发往还没有加入的地址。不计入流控，也不会重传。
    pub fn loose_pn(&mut self) -> u64 {
        self.s.loose_pn()
    }
    /// 全部路径，主用的一组在最前，中断的在最后。
    pub fn order(&self) -> &[u16] {
        &self.s.order
    }
    /// 时延最低的可用路径。
    pub fn best(&self) -> Option<u16> {
        self.s.best()
    }
    /// 平滑往返时延，秒；只取一个数，不必算出全部统计。
    pub fn srtt(&self) -> f64 {
        self.s.srtt
    }
    /// 接管另一条链路里还没有发出的包。对端重启后换新链路时使用。
    pub fn inherit(&mut self, old: &mut Link) {
        self.s.queue = std::mem::replace(&mut old.s.queue, Flows::new(0));
    }

    /// 处理一个已经解密、确认没有重放的包：明文在 buf 的数据报第 8 字节起，长 len。源包会取走 buf。
    #[allow(clippy::too_many_arguments)]
    pub fn on_packet(&mut self, now: f64, path: u16, class: u8, pn: u64, buf: &mut Buf, len: usize, sink: &mut impl Sink) {
        if len == 0 || len + 8 > Buf::RX_LEN {
            return;
        }
        self.s.touch(path, now);
        let m = &buf.datagram(len + 8)[8..];
        let kind = if class == 0 { 0 } else { m[0] };
        if kind != FEEDBACK && kind != NACK {
            self.r.arrived(class, pn, now);
        }
        let (r, q) = (&mut self.r, &mut self.s.queue);
        match kind {
            0 => {
                let n = frame_len(m);
                r.on_source(now, pn, std::mem::take(buf).into_symbol(n), q, sink);
            }
            RTX => r.on_rtx(now, m, q, sink),
            FEEDBACK => return self.s.on_feedback(now, m),
            NACK => return self.s.on_nack(now, m),
            POLICY => r.on_policy(now, m, q, sink),
            PROBE => return,
            k if k & 0xf0 == REPAIR => r.on_repair(now, pn, m, q, sink),
            k if k >> 4 == 5 => return sink.control(path, m),
            _ => return,
        }
        r.flush(now, q, sink);
    }

    /// 推进：判定丢包、调整、发送。返回下次应当调用的时刻，无事可做时为无穷大。
    pub fn poll(&mut self, now: f64, env: &Env, out: &mut impl Outlet, sink: &mut impl Sink) -> f64 {
        self.s.policy(now, env, out);
        let wake = self.r.tick(now, env, &mut self.s, out, sink);
        self.s.check(now, out);
        self.s.adapt(now);
        self.s.pump(now, out).min(wake)
    }

    pub fn stats(&self) -> Stats {
        let mut st = Stats::default();
        self.s.stats(&mut st);
        self.r.stats(&mut st);
        st
    }
    pub fn path_stats(&self, id: u16) -> Option<PathStats> {
        self.s.path_stats(id)
    }
    /// 想要多少条可用的承载；多于现有的时，由上层补开。
    pub fn want(&self) -> usize {
        self.s.want()
    }
    /// 已经停用很久、可以关掉的路径。
    pub fn spare_paths(&self, now: f64) -> Vec<u16> {
        self.s.spare(now)
    }
}
