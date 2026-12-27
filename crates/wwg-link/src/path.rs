//! 一条承载的发送状态与丢包判定。
use crate::PKT;
use crate::tide::Tide;
use std::collections::VecDeque;

/// 加入路径时由上层给出的属性。
#[derive(Clone, Copy, Debug)]
pub struct PathConf {
    /// 同一个对端地址、同一种承载的路径属于同一组；组内各条只是端口不同。
    pub group: u32,
    /// 选路时加在往返时延上的惩罚，秒。中继、TCP 比直连 UDP 大。
    pub penalty: f64,
    /// 经中继转发。直连一可用就立即换过去。
    pub relay: bool,
    /// TCP、TLS：不会丢包，积压时会拒收。
    pub reliable: bool,
    /// 内层帧上限。
    pub mtu: usize,
    /// 每个包在外层链路上比正文多出的字节数。
    pub overhead: usize,
    /// 验证时测得的往返时延，秒；0 为未知。
    pub rtt: f64,
    /// 对端确实在这个地址上。为 false 时只能发很少的数据，直到 [`crate::Link::prove`]：
    /// 来源地址可以伪造，否则成员能让别人向任意受害者满速发包。
    pub proven: bool,
}
/// 对端的地址得到证明之前，最多向它发这么多字节。正常情况下，一个往返之内就能证明，用不完。
const UNPROVEN: f64 = 65536.0;

#[derive(Clone, Copy, Debug)]
pub struct Rec {
    pub t: f64,
    pub round: u64,
    pub bytes: f64,
    pub sid: u64, // 源包编号；控制包为 NONE
    pub done: bool,
}
pub const NONE: u64 = u64::MAX;
/// 超过这个长度，就可能因为路径 MTU 变小而过不去。
pub const BIG: f64 = 1250.0;

/// 承载可以有几百条，每毫秒都要看一遍。字段按访问频率排列：挑选承载和判断丢包只读前两条缓存行。
#[repr(C, align(64))]
#[derive(Debug)]
pub struct Path {
    pub next_send: f64,
    pub inflight: f64,
    pub owd: f64, // 近期单向时延的最大值，缓慢回落
    pub min_owd: f64,
    pub min_rtt: f64, // 未知时为无穷大
    pub idle_since: f64,
    pub srtt: f64,
    pub used: bool, // 这个编号正在使用
    pub dead: bool,
    pub off: bool, // 没有启用
    pub reliable: bool,
    pub back: bool,  // 判定失效之后又有了回音
    pub trial: bool, // 地址还没有得到证明，最多再发 credit 字节
    prev_lost: bool,
    pub open: u32,     // 还没有结论的包数
    pub unheard: u32,  // 上次有回音以来丢了多少个
    pub big_lost: u32, // 大包连续丢了多少个
    // 第二条缓存行
    pub acked_time: f64,
    pub first_t: f64,   // 最早一条记录的发送时刻，没有记录时为无穷大；到期之前不必去读记录本身
    pub first_sid: u64, // 记录中最早的源包编号，没有则为 NONE
    pub heard: f64,     // 最近一次收到确认的时间；从没有在途到开始发包时，也从那一刻重新计
    pub proof: f64,     // 最近一次收到确认的时间
    pub last_rx: f64,   // 最近一次从这条承载收到包
    pub probe: f64,
    pub next_t: u64,
    pub oldest: u64,
    pub tide: Tide,
    pub log: VecDeque<Rec>, // 编号从 oldest 到 next_t 的发送记录，随在途量增减
    doubt: Vec<u64>,        // 上次有回音以来等得太久而算作丢失的源包；判定失效时连同在途的一起改道
    pub next_min: f64,
    pub min_until: f64,
    pub idle_total: f64,
    pub credit: f64,
    pub died: f64,                  // 判定失效的时刻
    pub off_since: f64,             // 停用的时刻
    pub rise: (f64, f64, f64, u32), // 启动阶段链路开始排队的时刻、最近的时刻，其间到达的字节数和包数（时刻都按对端时钟）
    pub conf: PathConf,
}

impl Path {
    pub fn new(t: f64, conf: PathConf, seed: u64) -> Path {
        Path {
            next_send: 0.0,
            inflight: 0.0,
            owd: 0.0,
            min_owd: f64::INFINITY,
            min_rtt: f64::INFINITY,
            idle_since: 0.0,
            srtt: if conf.rtt > 0.0 { conf.rtt } else { 0.1 },
            used: true,
            dead: false,
            off: true,
            reliable: conf.reliable,
            back: false,
            trial: !conf.proven,
            prev_lost: false,
            open: 0,
            unheard: 0,
            big_lost: 0,
            acked_time: 0.0,
            first_t: f64::INFINITY,
            first_sid: NONE,
            heard: t,
            proof: 0.0,
            last_rx: 0.0,
            probe: 0.0,
            next_t: 0,
            oldest: 0,
            tide: Tide::new(t, seed),
            log: VecDeque::new(),
            doubt: vec![],
            next_min: f64::INFINITY,
            min_until: 0.0,
            idle_total: 0.0,
            credit: UNPROVEN,
            died: 0.0,
            off_since: t,
            rise: (0.0, 0.0, 0.0, 0),
            conf,
        }
    }
    /// 正在使用。
    pub fn live(&self) -> bool {
        self.used && !self.dead && !self.off
    }
    /// 已经收到过确认，时延有了实测值。
    pub fn known(&self) -> bool {
        self.min_rtt.is_finite()
    }
    /// 不排队时的往返。还没有实测值时，先用加入时探测到的。
    pub fn base(&self) -> f64 {
        if self.known() { self.min_rtt } else { self.srtt }
    }
    /// 选路用的代价，秒。
    pub fn cost(&self) -> f64 {
        self.base() + self.conf.penalty
    }
    /// 链路上的排队时间。
    pub fn queue(&self) -> f64 {
        if self.min_owd.is_finite() { (self.owd - self.min_owd).max(0.0) } else { 0.0 }
    }
    /// 单向时延升高多少算作链路开始排队。
    pub fn rising(&self) -> f64 {
        (self.min_rtt / 8.0).clamp(0.004, 0.016) + 2.0 * PKT / self.tide.b
    }
    /// 多久没有回音就当作丢了。可靠承载只会迟到，不会丢，要等得久得多。
    pub fn patience(&self) -> f64 {
        2.0 * self.srtt + if self.reliable { 2.0 } else { 0.2 }
    }
    /// 移除已有结论的记录，并判定丢包：同一承载上晚发 25 毫秒的包已确认，或者太久没有回音。返回丢失数，丢的源包逐个报给 gone。
    pub fn sweep(&mut self, t: f64, mut gone: impl FnMut(u64)) -> u64 {
        let mut lost = 0;
        let patience = self.patience();
        while let Some(rec) = self.log.front() {
            if !rec.done {
                if self.acked_time - rec.t < 0.025 && t - rec.t < patience {
                    break;
                }
                self.inflight -= rec.bytes;
                self.open -= 1;
                lost += 1;
                self.big_lost += (rec.bytes > BIG) as u32;
                if rec.sid != NONE {
                    gone(rec.sid);
                }
                if self.acked_time - rec.t < 0.025 && rec.sid != NONE && self.doubt.len() < 8192 {
                    self.doubt.push(rec.sid);
                }
                let first = !self.prev_lost;
                if let Some(r) = self.tide.round(rec.round) {
                    r.lost += 1;
                    r.runs += first as u64;
                }
            }
            self.prev_lost = !rec.done;
            self.oldest += 1;
            self.log.pop_front();
        }
        self.mark_first();
        self.unheard += lost as u32;
        self.tide.settle(self.srtt);
        lost
    }
    /// 把空闲至今的时间记进当前这一轮。
    pub fn settle_idle(&mut self, t: f64) {
        self.idle_total += t - self.idle_since;
        self.tide.current().idle += t - self.idle_since;
    }
    fn mark_first(&mut self) {
        self.first_t = self.log.front().map_or(f64::INFINITY, |r| r.t);
        // 前面几十条全是控制包时不再往后找，沿用原来的值：偏小只是晚一点归还历史，没有害处。
        let found = self.log.iter().take(64).map(|r| r.sid).find(|&s| s != NONE);
        self.first_sid = found.unwrap_or(if self.log.len() > 64 { self.first_sid } else { NONE });
    }
    /// 收到确认，其中最新的一个包是 newest 时发出的。
    pub fn alive(&mut self, t: f64, newest: f64) {
        self.acked_time = self.acked_time.max(newest);
        // 迟到的确认只能证明那个包走到时线路还通，不能证明现在还通。
        let at = t.min(newest + self.srtt + 0.01);
        (self.heard, self.proof) = (self.heard.max(at), self.proof.max(at));
        (self.unheard, self.back) = (0, self.dead);
        self.doubt.clear();
    }
    /// 放弃全部在途记录，返回其中还没确认的源包编号。
    pub fn abandon(&mut self) -> Vec<u64> {
        let mut again = std::mem::take(&mut self.doubt);
        again.extend(self.log.drain(..).filter(|r| !r.done && r.sid != NONE).map(|r| r.sid));
        self.oldest = self.next_t;
        (self.open, self.inflight, self.first_t, self.first_sid) = (0, 0.0, f64::INFINITY, NONE);
        again
    }
}
