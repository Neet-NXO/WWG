//! 发送端：入口出队、选路、修复包、重传、确认处理。
use crate::flows::{Codel, Flows};
use crate::inner::*;
use crate::ladder::Ladder;
use crate::path::*;
use crate::recv::patience;
use crate::seq::Seq;
use crate::tide::START;
use crate::*;
use std::cmp::Reverse;
use std::collections::{BinaryHeap, VecDeque};
use std::ops::Range;
use wwg_base::{Rng, expand};
use wwg_fec::{Control, Gf, Input, Plan};

/// 允许提前这么久发送，把相邻的包攒成一批。
const QUANTUM: f64 = 0.0004;
/// 承载多时，同一条承载上连发可以提前的时间。
const AHEAD: f64 = 0.0015;
/// 源数据停顿这么久之后，才额外补发修复包。
const LULL: f64 = 0.0015;
/// 承载多时，每个丢了的包让在途上限放宽这么多秒的量。改为 0.03 时，丢两成的小包往返少 1 至 4 毫秒，速度慢一成以上。
const LINGER: f64 = 0.06;
/// 一帧反馈最多查找这么多个包号，正常时不过几千个。
const CONFIRMS: u64 = 16384;
/// 等着重传的包超过这么多个，每个只多发一份。
const CROWD: usize = 256;
/// 只占位的包号：发出去了，但不计入流控。
const UNTRACKED: u64 = u64::MAX;

/// 发过的源包。留到不会再用于编码和重传为止。
#[derive(Debug)]
struct Src {
    sym: Buf,
    t: f64,   // 最近一次发出的时刻；0 表示对端已收到
    rtx: f64, // 最近一次重传的时刻；正在排队等重传时为无穷大
}

pub(crate) struct Sender {
    pub tuning: Rc<Tuning>,
    gf: &'static Gf,
    pub rng: Rng,
    pub queue: Flows,
    room: f64,     // 入口最多积压这么多字节
    narrow: usize, // 正在用的承载里最小的 MTU
    pub paths: Vec<Path>,
    /// 路径按优先顺序排列，前 ready 条是现在可以同时使用的；启用其中前 ladder.n 条。
    pub order: Vec<u16>,
    pub ready: usize,
    primary: Option<u32>,
    better: Option<(u32, f64)>, // 哪一组从何时起一直更好
    fade: Option<(u32, f64)>,   // 正在换下的组，过渡到什么时候
    hint: (f64, f64),           // 换路时新路径从多快开始探测，这个值到什么时候作废
    pub ladder: Ladder,
    ctl: VecDeque<(Option<u16>, Buf)>,
    pn: [u64; 2],
    index: [Seq<u64>; 2], // 包号 -> 路径 16 位 ‖ 路径内序号 48 位
    src: Seq<Src>,        // 末尾就是下一个源包编号
    edge: u64,            // 此前的源包已不在编码窗口里，确认后即归还
    rtx: VecDeque<u64>,
    again: [VecDeque<(f64, u64)>; 4], // 重传包的后几份：（发送时刻，编号），错开发送，避免在同一串丢包里一起丢失
    pub fec: Control,
    credit: f64,
    spare: f64,
    turn: u64,
    pub srtt: f64,            // 各承载按带宽加权的往返时延
    base: f64,                // 不排队时的往返时延
    reorder: f64,             // 各承载之间的到达时间差
    pub(crate) probing: bool, // 过半带宽还在启动阶段
    settle: f64,              // 中断刚恢复，积压还没有发完；到这个时刻为止不因排队丢包
    halt: f64,                // 从何时起一条能用的承载也没有；0 为有
    pub busy: f64,
    pub peer_busy: f64,
    used: f64, // 源数据速率，字节每秒
    flow: f64, // 近期峰值总速率
    behind: bool,
    slowed: f64,
    limit: f64, // 总发送速率上限，字节每秒；由对端的解码能力决定
    gate: f64,
    seen_sid: u64,
    seen_bytes: u64,
    last_policy: f64,
    pace: f64, // 离下一个策略包的间隔，在平均值的几成上下浮动
    last_src: f64,
    resent: f64, // 最近一次重传的时刻
    echo: f64,   // 得到确认的包里，最晚发出的是何时发出的
    last_pump: f64,
    checked: f64,
    arranged: f64,
    swept: f64,
    gap_probe: f64,    // 下次试探没有回音的承载的时刻
    newest: Vec<f64>,  // 处理一次反馈时的临时表：各承载最新确认的包是何时发的
    touched: Vec<u16>, // 本次反馈涉及的承载
    heap: Heap,
    scratch: Vec<u8>,
    pub st: Stats,
}
/// 可用承载，按预计到达时刻排序。
type Heap = BinaryHeap<Reverse<(i64, u16)>>;

/// 还不知道带宽时，入口至少能积压这么多字节，避免误丢内层慢启动的包。
const ROOM: f64 = 4e6;
/// 全部承载中断后，入口的包最多留这么久，秒。
const PATIENCE: f64 = 5.0;

impl Sender {
    pub fn new(t: f64, tuning: Rc<Tuning>, seed: u64) -> Self {
        let mut rng = Rng(seed);
        Sender {
            gf: wwg_fec::gf(),
            queue: Flows::new(rng.next()),
            room: ROOM,
            narrow: 1280,
            ladder: Ladder::new(tuning.max_paths),
            tuning,
            rng,
            paths: vec![],
            order: vec![],
            ready: 0,
            primary: None,
            better: None,
            fade: None,
            hint: (0.0, 0.0),
            ctl: VecDeque::new(),
            pn: [0; 2],
            index: Default::default(),
            src: Seq::default(),
            edge: 0,
            rtx: VecDeque::new(),
            again: Default::default(),
            fec: Control::default(),
            credit: 0.0,
            spare: 0.0,
            turn: 0,
            srtt: 0.1,
            base: 0.1,
            reorder: 0.0,
            probing: true,
            settle: 0.0,
            halt: 0.0,
            busy: 0.0,
            peer_busy: 0.0,
            used: 0.0,
            flow: 0.0,
            behind: false,
            slowed: 0.0,
            limit: 1e10,
            gate: 0.0,
            seen_sid: 0,
            seen_bytes: 0,
            last_policy: 0.0,
            pace: 1.0,
            last_src: 0.0,
            resent: 0.0,
            echo: 0.0,
            last_pump: t,
            checked: t,
            arranged: t,
            swept: t,
            gap_probe: 0.0,
            newest: vec![],
            touched: vec![],
            heap: Heap::new(),
            scratch: vec![],
            st: Stats::default(),
        }
    }

    fn next_sid(&self) -> u64 {
        self.pn[0]
    }
    pub fn live(&self) -> impl Iterator<Item = &Path> {
        self.paths.iter().filter(|p| p.live())
    }

    // ------------------------------------------------------------ 路径

    pub fn add_path(&mut self, t: f64, conf: PathConf) -> u16 {
        let seed = self.rng.next();
        let mut new = Path::new(t, conf, seed);
        let id = match self.paths.iter().position(|p| !p.used) {
            Some(i) => {
                // 序号接着用，旧路径遗留的确认才不会记到新路径上。
                new.next_t = self.paths[i].next_t;
                new.oldest = new.next_t;
                self.paths[i] = new;
                i
            }
            None => {
                self.paths.push(new);
                self.paths.len() - 1
            }
        };
        if self.live().next().is_none() && conf.rtt > 0.0 {
            (self.srtt, self.base) = (conf.rtt, conf.rtt);
        }
        self.arrange(t);
        id as u16
    }

    pub fn remove_path(&mut self, t: f64, id: u16) {
        let Some(p) = self.paths.get_mut(id as usize).filter(|p| p.used) else { return };
        let again = p.abandon();
        (p.used, p.off) = (false, true);
        self.resend(again);
        self.arrange(t);
    }
    pub fn prove(&mut self, id: u16) {
        if let Some(p) = self.paths.get_mut(id as usize) {
            p.trial = false;
        }
    }
    /// 正在使用，但地址还没有得到证明。
    pub fn on_trial(&self, id: u16) -> bool {
        self.paths.get(id as usize).is_some_and(|p| p.used && p.trial)
    }
    pub fn set_mtu(&mut self, id: u16, mtu: usize) {
        if let Some(p) = self.paths.get_mut(id as usize) {
            if mtu < p.conf.mtu && p.big_lost > 0 {
                // 大包丢失是因为走不过去，修复包也一样大，补不了。
                p.tide.disown();
                self.fec.forget();
            }
            p.conf.mtu = mtu;
            p.big_lost = 0;
        }
        self.measure();
    }
    /// 正在用的承载里最窄的一条；每读一个包都要问，所以只在有变化时才算。
    pub fn mtu(&self) -> usize {
        self.narrow
    }
    fn measure(&mut self) {
        let of = |it: &mut dyn Iterator<Item = &Path>| it.map(|p| p.conf.mtu).min();
        let least = of(&mut self.live()).or(of(&mut self.paths.iter().filter(|p| p.used)));
        self.narrow = least.unwrap_or(1280);
    }
    pub fn reset_path(&mut self, t: f64, id: u16) {
        if let Some(p) = self.paths.get_mut(id as usize).filter(|p| p.used) {
            p.tide.renew(t);
            (p.min_rtt, p.min_owd, p.next_min, p.owd) = (f64::INFINITY, f64::INFINITY, f64::INFINITY, 0.0);
            p.rise = (0.0, 0.0, 0.0, 0);
        }
    }
    pub fn touch(&mut self, id: u16, t: f64) {
        if let Some(p) = self.paths.get_mut(id as usize) {
            // 停用的路径上又收到包：对方那边多半已经恢复，不等间隔，马上试探。
            if p.dead && t - p.last_rx > 0.02 {
                p.probe = 0.0;
            }
            p.last_rx = t;
        }
    }
    /// 上层知道情况有变，停用的路径可能又通了：马上试探。
    pub fn retry(&mut self, id: u16) {
        if let Some(p) = self.paths.get_mut(id as usize) {
            p.probe = 0.0;
        }
    }

    /// 重新排列路径：代价最低的一组在前；时延相近的其他组与它交错排列，一起增加带宽；其余的备用。
    pub fn arrange(&mut self, t: f64) {
        self.arranged = t;
        struct Group {
            id: u32,
            cost: f64,
            rtt: f64,
            relay: bool,
            reliable: bool,
            paths: Vec<u16>,
        }
        let mut groups: Vec<Group> = vec![];
        let mut dead = vec![];
        for (i, p) in self.paths.iter().enumerate().filter(|x| x.1.used) {
            if p.dead {
                dead.push(i as u16);
                continue;
            }
            let c = &p.conf;
            match groups.iter_mut().find(|g| g.id == c.group) {
                Some(g) => {
                    // 同组各条共用一个端点，最小时延取其中最小的，不受个别承载排队影响。
                    if p.known() || g.cost > p.cost() {
                        g.cost = g.cost.min(p.cost());
                        g.rtt = g.rtt.min(p.cost() - c.penalty);
                    }
                    g.paths.push(i as u16);
                }
                None => {
                    groups.push(Group { id: c.group, cost: p.cost(), rtt: p.cost() - c.penalty, relay: c.relay, reliable: c.reliable, paths: vec![i as u16] })
                }
            }
        }
        let mut fresh = false;
        if groups.is_empty() {
            if self.halt == 0.0 {
                self.halt = t;
            }
        } else if self.halt != 0.0 {
            // 真正停下比判定中断要早。
            if t - self.halt < PATIENCE {
                self.queue.forgive(self.halt.min(self.last_src), t);
                self.settle = t + (10.0 * self.srtt).max(1.0);
            }
            fresh = true;
            self.halt = 0.0;
        }
        groups.sort_by(|a, b| a.cost.total_cmp(&b.cost));
        // 正在用的一组要明显变差（持续 3 秒差两成以上）才换；从中继换到直连不必等。
        let cur = groups.iter().position(|g| Some(g.id) == self.primary);
        let pick = match (cur, groups.first()) {
            (_, None) => None,
            (None, Some(_)) => Some(0),
            (Some(0), _) => {
                self.better = None;
                Some(0)
            }
            (Some(c), Some(best)) => {
                if best.cost > 0.8 * groups[c].cost {
                    self.better = None;
                    Some(c)
                } else {
                    let since = self.better.filter(|b| b.0 == best.id).map_or(t, |b| b.1);
                    self.better = Some((best.id, since));
                    Some(if t - since >= 3.0 || (groups[c].relay && !best.relay) { 0 } else { c })
                }
            }
        };
        if let Some(k) = pick {
            if self.primary.is_some_and(|o| o != groups[k].id) {
                // 新路径多半与原来的差不多快，从四分之一开始探测，比从头开始早几个往返跑满。
                self.hint = (0.25 * self.capacity().max(self.hint.0), t + 5.0);
            }
            if let Some(old) = self.primary.filter(|&o| o != groups[k].id && groups.iter().any(|g| g.id == o)) {
                // 旧的一组再陪跑一阵：新路径要从头探测带宽，马上只用它会让速率跌下去。
                self.fade = Some((old, t + (8.0 * self.srtt).clamp(0.5, 3.0)));
            }
            self.primary = Some(groups[k].id);
            let g = groups.remove(k);
            groups.insert(0, g);
        }
        let fade = self.fade.filter(|f| t < f.1).map(|f| f.0);
        if fade.is_none() {
            self.fade = None;
        }
        let same = |g: &Group| g.relay == groups[0].relay && g.reliable == groups[0].reliable && g.rtt <= 1.5 * groups[0].rtt + 0.003;
        let joint = groups.iter().take_while(|g| g.id == groups[0].id || same(g) || Some(g.id) == fade).count();
        self.order.clear();
        let most = groups[..joint].iter().map(|g| g.paths.len()).max().unwrap_or(0);
        for k in 0..most {
            self.order.extend(groups[..joint].iter().filter_map(|g| g.paths.get(k)));
        }
        self.ready = self.order.len();
        for g in &groups[joint..] {
            self.order.extend(&g.paths);
        }
        self.order.extend(dead);
        let n = self.ladder.n;
        self.probing |= fresh;
        self.enable(n, t, if fresh { -1.0 } else { 0.9 * self.ladder.unit });
    }

    /// 正在从一组路径换到另一组。
    pub fn changing(&self) -> bool {
        self.fade.is_some()
    }
    /// 启用前 n 条承载，停用其余的。停用的承载不再发新包，在途的包照常确认。
    pub fn enable(&mut self, n: usize, t: f64, b: f64) {
        let n = n.max(if self.fade.is_some() { 2 } else { 1 }).min(self.ready);
        let mut changed = false;
        // 新开的承载先沿用同伴测得的随机丢包率，见 Tide::recall。
        let (floor, old) = self.live().filter(|p| !p.tide.startup).fold((0.0, 0.0), |a, p| (a.0 + p.tide.p0, a.1 + 1.0));
        for (k, &i) in self.order.iter().enumerate() {
            let p = &mut self.paths[i as usize];
            if k < n && p.off {
                changed = true;
                p.off = false;
                let was = p.tide.renew(t);
                if !was.startup && t - p.off_since < 30.0 {
                    p.tide.recall(&was);
                }
                if b < 0.0 {
                    // 中断后先回来的一两条：不能只用单条原来的那一份带宽，从原来总带宽的一部分起重新加速。
                    // 单条可能被中间链路限速，所以不超过原来单条的几倍；原来就用着很多条的，每条能跑多快早已测准。
                    let times = if self.ladder.n > 4 { 1.0 } else { 4.0 };
                    let most = if self.ladder.unit > 0.0 { times * self.ladder.unit } else { f64::INFINITY };
                    p.tide.b = was.b.max(self.hint.0.min(most)).max(START);
                } else if b > 0.0 {
                    // 已经知道单条承载大概能跑多快，不必从头探测，避免冲出排队。
                    p.tide.resume(if was.startup { b } else { b.max(0.9 * was.b) });
                    if was.startup && old > 0.0 {
                        p.tide.p0 = floor / old;
                    }
                } else if t - p.off_since < 30.0 {
                    if was.startup {
                        p.tide.b = was.b;
                    } else {
                        p.tide.resume(0.9 * was.b);
                    }
                } else if t < self.hint.1 {
                    p.tide.b = self.hint.0.max(START);
                }
                p.next_send = t;
                p.heard = t;
                p.unheard = 0;
                p.idle_since = 0.0;
            } else if k >= n && !p.off {
                changed = true;
                (p.off, p.off_since) = (true, t);
            }
        }
        if changed {
            self.ladder.mark.2 = f64::NAN;
        }
        self.measure();
    }

    /// 时延最低的可用承载；控制消息走这里。
    pub fn best(&self) -> Option<u16> {
        let key = |i: &u16| {
            let p = &self.paths[*i as usize];
            (!p.live(), p.dead, p.srtt)
        };
        self.order.iter().copied().min_by(|a, b| key(a).partial_cmp(&key(b)).unwrap())
    }
    /// 反馈在最近收到过包的承载之间轮流发送，单条承载中断不影响。
    pub fn return_path(&self, t: f64, turn: &mut usize) -> Option<u16> {
        let n = self.paths.len();
        let near = |k: &usize| self.paths[*k].used && t - self.paths[*k].last_rx < 0.1;
        let i = (1..=n).map(|k| (*turn + k) % n).find(near);
        match i {
            Some(i) => {
                *turn = i;
                Some(i as u16)
            }
            None => self.best(),
        }
    }

    // ------------------------------------------------------------ 发包

    pub fn next_pn(&self, class: u8) -> u64 {
        self.pn[class as usize]
    }
    pub fn loose_pn(&mut self) -> u64 {
        self.index[1].push(UNTRACKED);
        self.pn[1] += 1;
        self.pn[1] - 1
    }
    /// 发出不计入流控的包：反馈和补包请求。
    pub fn send_plain(&mut self, path: u16, body: &[u8], out: &mut impl Outlet) {
        let pn = self.loose_pn();
        self.st.wire_tx += (body.len() + self.paths[path as usize].conf.overhead) as u64;
        out.send(path, 1, pn, body);
    }

    /// 发出计入流控的包，返回它在外层链路上的字节数。
    fn track(&mut self, t: f64, path: u16, class: usize, sid: u64, body: &[u8], out: &mut impl Outlet) -> f64 {
        let pn = self.pn[class];
        self.pn[class] += 1;
        out.send(path, class as u8, pn, body);
        let p = &mut self.paths[path as usize];
        let bytes = (body.len() + p.conf.overhead) as f64;
        let id = p.next_t;
        p.next_t += 1;
        if p.open == 0 {
            p.heard = t;
        }
        if p.log.is_empty() {
            (p.first_t, p.first_sid) = (t, sid);
        } else if p.first_sid == NONE {
            p.first_sid = sid;
        }
        p.log.push_back(Rec { t, round: p.tide.round_id(), bytes, sid, done: false });
        p.open += 1;
        p.inflight += bytes;
        if p.trial {
            p.credit -= bytes;
        }
        self.index[class].push((path as u64) << 48 | id & 0xffff_ffff_ffff);
        let r = p.tide.current();
        if r.sent == 0 {
            r.tx.0 = t;
        }
        r.tx.1 = t;
        r.sent += 1;
        self.st.wire_tx += bytes as u64;
        self.st.sent += 1;
        bytes
    }

    pub fn control(&mut self, path: Option<u16>, body: &[u8]) {
        let mut b = Buf::new();
        b.extend_from_slice(&body[..body.len().min(1450)]);
        self.ctl.push_back((path, b));
    }

    /// 一个随机长度的填充包：对端会确认它，用来试探承载还通不通。
    fn probe(&mut self, t: f64, path: u16, out: &mut impl Outlet) {
        let mut m = [0; 64];
        m[0] = PROBE;
        let n = 1 + self.rng.below(60) as usize;
        self.track(t, path, 1, NONE, &m[..n], out);
    }

    // ------------------------------------------------------------ 入口

    pub fn push(&mut self, t: f64, slot: usize, sym: Buf) {
        if self.queue.is_empty() && t - self.last_src > 30.0 && self.last_src > 0.0 {
            // 停了很久，原来的带宽只能当参考。
            for p in self.paths.iter_mut().filter(|p| p.live()) {
                let was = p.tide.renew(t);
                p.tide.b = (0.5 * was.b).max(START);
                p.idle_since = 0.0;
            }
        }
        self.queue.push(slot, t, sym, self.room);
    }
    /// 硬上限只防止内存失控；正常的排队控制由出队时的 CoDel 完成。
    fn limit_queue(&mut self, t: f64) {
        // 带宽估计会短暂下跌，按近期实际速率兜底，否则会一次误丢上万个包。
        self.room = self.capacity().max(self.flow) * (self.tuning.late * self.base).max(0.05) + 128.0 * PKT;
        // 正在换路时也留够：内层发出的都留着，接通后继续发。
        if self.probing || t < self.settle || self.ladder.growing(t, self.srtt) || (self.halt != 0.0 && t - self.halt < PATIENCE) {
            self.room = self.room.max(ROOM);
        }
    }
    fn capacity(&self) -> f64 {
        self.order[..self.ladder.n.min(self.ready)].iter().map(|&i| self.paths[i as usize].tide.b).sum()
    }

    /// 从入口取下一个包：各流轮流，每条流各自控制排队时间。
    fn dequeue(&mut self, t: f64) -> Option<Buf> {
        let (o, base) = (&self.tuning, self.base);
        let c = Codel {
            target: (o.aqm * base).max(0.005),
            loose: o.stiff * base,
            late: o.late * base.max(0.02),
            interval: self.srtt.max(0.02),
            srtt: self.srtt,
            // 每条流一次最多连发四分之一毫秒的量：太短会打散对端写回网卡时的合并，多费算力。
            quantum: (self.used * 0.00025).clamp(1514.0, 32e3) as usize,
            pause: self.probing || t < self.settle || self.ladder.growing(t, self.srtt),
            goal: o.goal * base,
        };
        let (wait, pkt) = self.queue.pop(t, &c)?;
        if self.queue.is_empty() {
            self.settle = 0.0;
        }
        self.st.wait_in.0 += wait;
        self.st.wait_in.1 += 1.0;
        Some(pkt)
    }

    // ------------------------------------------------------------ 策略

    /// 还有源数据要发、要重传，或者刚发过。空闲时不发任何包。
    /// 停发之后接着发一阵策略包，告诉对端发到了哪个编号，它才知道末尾缺了几个；对端一直没有回音时多发一阵，
    /// 直到它也会放弃的时候。
    fn active(&self, t: f64) -> bool {
        let last = self.last_src.max(self.resent);
        let told = self.echo > last; // 对端收到过在那之后发出的包
        let more = if told { (4.0 * self.srtt).max(1.0) } else { patience(self.srtt) };
        !self.queue.is_empty() || !self.rtx.is_empty() || t - last < more || self.paths.iter().any(|p| p.first_sid != NONE)
    }

    pub fn policy(&mut self, t: f64, env: &Env, out: &mut impl Outlet) {
        let mut dt = t - self.last_policy;
        if dt < (self.srtt / 4.0).clamp(0.01, 0.1) * self.pace || !self.active(t) {
            return;
        }
        if dt > 1.0 {
            // 刚从空闲中恢复，之前的统计没有意义。
            dt = 0.1;
            (self.seen_sid, self.seen_bytes, self.used, self.flow) = (self.next_sid(), self.st.wire_tx, 0.0, 0.0);
        }
        (self.last_policy, self.pace) = (t, self.rng.range(0.7, 1.3));
        self.busy = env.busy;
        // 两端中较忙的一端决定。对端解码跟不上时，降低总发送速率，而不是让它丢弃修复包。
        let busy = self.busy.max(self.peer_busy);
        let flow = (self.st.wire_tx - self.seen_bytes) as f64 / dt;
        self.seen_bytes = self.st.wire_tx;
        self.flow = flow.max(self.flow * (1.0 - 0.5 * dt / self.srtt).max(0.0)); // 近期峰值；空闲的一小段不能当成对端的能力
        if self.behind {
            if t - self.slowed > self.srtt {
                self.limit = self.tuning.cut * self.limit.min(self.flow);
                self.slowed = t;
            }
        } else {
            self.limit = (self.limit * 1.02).min(1e10);
        }
        self.behind = false;
        let x = (self.next_sid() - self.seen_sid) as f64 * PKT / dt;
        self.seen_sid = self.next_sid();
        self.used += (x - self.used) * 0.2;
        let (mut total, mut p, mut k, mut n, mut fresh, mut lossy) = (0.0, 0.0, 0.0, 0, true, false);
        for x in self.live() {
            let d = &x.tide;
            total += d.b;
            p += d.b * d.p0;
            k += d.b * d.kappa;
            n += 1;
            fresh &= d.startup;
            lossy |= !x.reliable;
        }
        if n == 0 {
            return;
        }
        let (mut sent, mut lost, mut runs) = (0.0, 0.0, 0.0);
        for x in &mut self.paths {
            let new = std::mem::take(&mut x.tide.tally);
            (sent, lost, runs) = (sent + new.0, lost + new.1, runs + new.2);
        }
        let next_sid = self.next_sid();
        self.fec.update(&Input {
            t,
            dt,
            srtt: self.srtt,
            paths: n,
            capacity: total,
            p0: p / total,
            kappa: k / total,
            sent,
            lost,
            runs,
            used: self.used,
            busy,
            fresh,
            next_sid,
            allowed: self.tuning.fec && lossy,
        });
        let mut m = [0u8; 64];
        m[0] = POLICY;
        m[1..6].copy_from_slice(&next_sid.to_be_bytes()[3..]);
        m[6..8].copy_from_slice(&((self.fec.w * self.fec.stride) as u16).to_be_bytes());
        m[8..12].copy_from_slice(&((self.srtt * 1e6) as u32).to_be_bytes());
        m[12..16].copy_from_slice(&((self.reorder * 1e6) as u32).to_be_bytes());
        let n = 16 + self.rng.below(41) as usize;
        if let Some(i) = self.best() {
            self.track(t, i, 1, NONE, &m[..n], out);
        }
    }

    // ------------------------------------------------------------ 检查

    /// 逐条检查所有承载的工作每毫秒做一次。
    pub fn check(&mut self, t: f64, out: &mut impl Outlet) {
        if self.ladder.n > 4 && t - self.checked < (self.srtt / 25.0).clamp(0.001, 0.002) {
            return;
        }
        self.checked = t;
        self.sweep(t);
        self.health(t, out);
        self.limit_queue(t);
        if t - self.arranged > if self.fade.is_some() { 0.1 } else { 1.0 } && self.paths.len() > 1 {
            self.arrange(t);
        }
        if t - self.swept > 10.0 {
            self.swept = t;
            self.queue.sweep(t);
        }
    }

    fn sweep(&mut self, t: f64) {
        let until = self.quiet(t);
        for p in &mut self.paths {
            if p.acked_time - p.first_t >= 0.025 || t - p.first_t >= p.patience() {
                self.st.lost += settle(p, &mut self.src, t, until);
            }
        }
    }
    /// 历史留多久，秒。
    fn keep(&self) -> f64 {
        2.5 * self.srtt + 0.05
    }
    /// 已经有一会儿没有新的源包时，返回这时丢的包要当作何时发出的，见 settle。
    fn quiet(&self, t: f64) -> Option<f64> {
        (t - self.last_src > 0.5 * self.srtt).then(|| t + (patience(self.srtt) - self.keep()).max(0.0))
    }

    /// 检查承载是否失效；失效承载上未确认的源包立即改走其他承载。
    fn health(&mut self, t: f64, out: &mut impl Outlet) {
        let up = |p: &&Path| p.used && !p.dead;
        let many = self.paths.iter().filter(up).count() > 1;
        // 最新确认时间的前两名：判断某条承载时，取除它以外的最大值。
        let (mut top, mut second) = ((0.0, usize::MAX), 0.0f64);
        for (i, p) in self.paths.iter().enumerate().filter(|x| up(&x.1)) {
            if p.acked_time > top.0 {
                second = top.0;
                top = (p.acked_time, i);
            } else {
                second = second.max(p.acked_time);
            }
        }
        let (mut changed, until) = (false, self.quiet(t));
        for i in 0..self.paths.len() {
            let p = &mut self.paths[i];
            if !p.used {
                continue;
            }
            if p.dead {
                if p.back {
                    // 有回音了。
                    (p.back, p.dead, p.off) = (false, false, true);
                    changed = true;
                } else if t > p.probe {
                    p.probe = t + (t - p.died).clamp(0.03, 0.5) * if t - p.died > 30.0 { 10.0 } else { 1.0 };
                    self.probe(t, i as u16, out);
                }
                continue;
            }
            // 其他承载上晚发很久的包都已确认，这一条仍毫无回音，才能断定是它失效。
            // 只看“多久没收到确认”不行：对端卡顿时所有承载都会停，误判会引发成片重传。
            let newest = if top.1 == i { second } else { top.0 };
            // 接连几十个包都没有回音，不会是碰巧丢光的，等过一个往返就够了：往返时延总比单向时延大。
            // 包少时难以分辨，慢速承载光是把在途的这些送完也要多等一阵，等得久些。
            let bar = if p.reliable {
                (10.0 * p.srtt + 5.0 * p.inflight / p.tide.b).max(0.5)
            } else if p.open >= 64 {
                (1.25 * p.srtt + 0.02).max(0.05)
            } else {
                (2.0 * p.srtt + p.inflight / p.tide.b).max(0.1)
            };
            // 从来没有得到过确认的也要判：备用的承载闲置久了，中间的地址转换可能早已忘了它，启用后一个包也到不了。
            if !(many && p.open >= 5 && newest - p.heard > bar) {
                continue;
            }
            // 先去掉已有结论的记录，才知道最早一个没有回音的包是何时发的。早于最近一次确认的不算：
            // 它们夹在得到确认的包中间，只是丢了。刚停用的承载就只剩这样的包，不能因此判定失效。
            self.st.lost += settle(p, &mut self.src, t, until);
            let mut tail = p.log.iter().filter(|r| !r.done && r.t > p.acked_time);
            let since = p.heard.max(tail.next().map_or(t, |r| r.t));
            let count = 1 + tail.count();
            // 慢速承载在途只有十几个包，一次突发就能全部丢光，与失效分不清。这里宁可早判：
            // 立即改道重发，紧接着频繁探测，几十毫秒就能恢复，原有的带宽估计也保留。
            if count as f64 >= 5.0 + 20.0 * p.tide.p0 && newest - since > bar {
                // 同组另有承载在那之后还得到过确认，就只是这一条的事。否则整组多半都不通：比它更久没有回音的
                // 一起停用，免得换过去再逐条等；还通的话一个往返后就会恢复。
                let (group, heard, after) = (p.conf.group, p.heard, since + 1.5 * p.srtt);
                let near = |q: &Path| q.used && !q.dead && q.conf.group == group;
                let alone = self.paths.iter().enumerate().any(|(k, q)| k != i && near(q) && q.proof > after);
                for k in 0..self.paths.len() {
                    if k == i || !alone && near(&self.paths[k]) && self.paths[k].heard <= heard {
                        self.bury(t, k);
                    }
                }
                changed = true;
            }
        }
        // 正在用的承载忽然都没有回音，而另有备用：两边同时试探，几十毫秒后就能分出是哪边的问题。
        let quiet = |p: &Path| p.open > 0 && t - p.heard > 1.2 * p.srtt + 0.03;
        if many && self.live().next().is_some() && self.live().all(quiet) && t > self.gap_probe {
            self.gap_probe = t + (0.25 * self.srtt).clamp(0.01, 0.1);
            // 每组挑一条：同组的多半一起中断，只试它们分不出来。
            let mut list: Vec<u16> = vec![];
            for &i in &self.order {
                let p = &self.paths[i as usize];
                if !p.dead && list.len() < 4 && !list.iter().any(|&j| self.paths[j as usize].conf.group == p.conf.group) {
                    list.push(i);
                }
            }
            for i in list {
                self.probe(t, i, out);
            }
        }
        if changed {
            self.arrange(t);
        }
        let (mut sum, mut all, mut young, mut base) = (0.0, 0.0, 0.0, 0.0);
        let (mut hi, mut lo, mut n) = (0.0f64, f64::INFINITY, 0);
        for p in self.paths.iter().filter(|p| p.live() && p.known()) {
            let b = p.tide.b;
            // 按带宽加权平均；取最大值时，几百条中最慢的一条会把所有等待时间一起拉长。
            sum += p.srtt * b;
            base += p.min_rtt * b;
            all += b;
            young += if p.tide.startup { b } else { 0.0 };
            (hi, lo, n) = (hi.max(p.owd), lo.min(p.min_owd), n + 1);
        }
        if n > 0 {
            (self.srtt, self.base) = (sum / all, base / all);
            // 过半带宽还在启动阶段，才算带宽未知；几百条中总有几条在重新探测，不能因此停掉排队控制。
            self.probing = young > 0.5 * all;
            self.reorder = if n > 1 { (hi - lo).max(0.0) + 0.003 } else { 0.0 };
        }
    }

    /// 承载失效：未确认的源包改走其他承载。
    fn bury(&mut self, t: f64, i: usize) {
        let p = &mut self.paths[i];
        (p.died, p.dead, p.back, p.probe) = (t, true, false, t);
        let again = p.abandon();
        let was = p.tide.renew(t);
        self.hint = (0.25 * was.b, t + 5.0);
        if was.many {
            // 承载很多时，单条的带宽和丢包率早已测准，恢复后接着用；从头探测会冲出几倍的排队。
            p.tide.resume(0.9 * was.b);
            p.tide.recall(&was);
        } else {
            p.tide.b = (was.b * 0.5).max(START);
        }
        p.next_send = 0.0;
        self.st.failovers += 1;
        self.resend(again);
    }
    /// 上层断定现有的承载全都不通了（只有一条，或者没有流量时，这里判断不出来）。之后加入的、或者重新有回音的才会用。
    pub fn cut(&mut self, t: f64) {
        let all = self.capacity();
        for i in 0..self.paths.len() {
            if self.paths[i].used && !self.paths[i].dead {
                self.bury(t, i);
            }
        }
        if all > 0.0 {
            self.hint = (0.25 * all, t + 5.0);
        }
        self.arrange(t);
    }

    /// 上层发现对方的地址变了，这一条多半已经不通。其余照常；它还通的话，一个往返后就会恢复。
    pub fn suspect(&mut self, t: f64, i: u16) {
        if self.paths.get(i as usize).is_some_and(|p| p.used && !p.dead) {
            self.bury(t, i as usize);
            self.arrange(t);
        }
    }

    /// 所有承载都很久没有回音：继续发源数据只会全部丢掉，先只发探测包。
    fn stalled(&self, t: f64) -> bool {
        let gone = |p: &Path| p.unheard >= 5 && t - p.heard > (4.0 * p.srtt).max(1.0);
        self.live().next().is_some() && self.live().all(gone)
    }

    /// 重新排队发送：这些包所在的承载已经失效或移除。
    fn resend(&mut self, again: Vec<u64>) {
        for sid in again {
            if let Some(k) = self.src.get_mut(sid)
                && k.rtx != f64::INFINITY
            {
                k.rtx = f64::INFINITY;
                self.rtx.push_back(sid);
            }
        }
        // 几条承载各交回一批，合起来按先后发：对端按序交付，先补上最早的。
        self.rtx.make_contiguous().sort_unstable();
    }

    // ------------------------------------------------------------ 发送

    /// 按流控速率发送；返回下一次应当醒来的时间。
    pub fn pump(&mut self, t: f64, out: &mut impl Outlet) -> f64 {
        let dt = t - self.last_pump;
        let due = self.ladder.n <= 4 || dt >= (self.srtt / 25.0).clamp(0.001, 0.002);
        if due {
            self.last_pump = t;
            let many = self.ladder.n.min(self.ready) >= 4;
            for p in self.paths.iter_mut().filter(|p| p.used && !(p.off && p.open == 0)) {
                // 约 4 个往返回落到当前水平。
                p.owd -= p.queue() * (dt / (4.0 * p.srtt)).min(1.0);
                p.tide.many = many;
                // 正在闲着的时间也要记进当前这一轮。只在恢复发送时补记的话，只有控制包的轮次会被当成
                // 已经喂满，启动阶段在有数据之前就结束，新连接只能从很低的估计慢慢往上探。
                if p.idle_since > 0.0 && t > p.idle_since {
                    p.settle_idle(t);
                    p.idle_since = t;
                }
                if p.tide.maybe_new_round(t, p.srtt) {
                    p.tide.settle(p.srtt);
                }
            }
            self.release(t);
        }
        for q in &mut self.again {
            while q.front().is_some_and(|x| x.0 <= t) {
                self.rtx.push_back(q.pop_front().unwrap().1);
            }
        }
        while let Some((path, b)) = self.ctl.pop_front() {
            let live = path.filter(|&i| self.paths.get(i as usize).is_some_and(|p| p.used));
            if let Some(i) = live.or_else(|| self.best()) {
                self.track(t, i, 1, NONE, &b, out);
            }
        }
        let mut heap = std::mem::take(&mut self.heap);
        heap.clear();
        let wake = self.dispatch(t, &mut heap, out);
        self.heap = heap;
        let wake = self.again.iter().filter_map(|q| q.front()).fold(wake, |a, x| a.min(x.0));
        // 有包在途或刚发过时每两毫秒看一次；空闲后不再醒来。
        if self.active(t) { wake.min(t + 0.002) } else { self.rest(t) }
    }

    /// 空闲：约十秒后收回内存，然后一直睡到有事为止。
    fn rest(&mut self, t: f64) -> f64 {
        if self.src.len() == 0 && self.queue.is_empty() && t - self.last_src > 10.0 {
            self.src.shrink();
            self.index.iter_mut().for_each(|x| x.shrink());
            self.paths.iter_mut().for_each(|p| p.log.shrink_to(0));
            (self.heap, self.scratch, self.rtx, self.again, self.ctl) = Default::default();
            self.queue.sweep(t);
            return if t - self.last_src > 61.0 { f64::INFINITY } else { t + 20.0 };
        }
        t + if self.paths.iter().any(|p| p.open > 0) { 0.05 } else { 1.0 }
    }

    /// 历史包只留到不会再用于编码和重传为止，其余归还复用，内存随实际在途量增减。
    fn release(&mut self, t: f64) {
        let next = self.next_sid();
        // 按时间归还，不按速率折算：速率骤降时，之前高速发出的包仍在途中，还可能要重传。
        let keep = self.keep();
        let idle = t - self.last_src > 1.0;
        let near = if idle { 0 } else { 2 * (self.fec.w * self.fec.stride) as u64 + 1024 };
        while self.edge + near < next {
            if let Some(k) = self.src.get_mut(self.edge).filter(|k| k.t == 0.0) {
                k.sym = Buf::default();
            }
            self.edge += 1;
        }
        // 还没有结论的包一律保留：承载中断要过一两百毫秒才能判定，判定后全靠这份历史改道重发。
        let open = self.paths.iter().map(|p| p.first_sid).chain(self.rtx.iter().copied()).chain(self.again.iter().flatten().map(|x| x.1)).min().unwrap_or(NONE);
        while let Some(k) = self.src.front() {
            let sid = self.src.base();
            if !(sid < open && sid + near < next && (t - k.t > keep || sid + RING < next)) {
                break;
            }
            self.src.pop();
        }
        // 确认记录：包号对应的发送记录已有结论，就不再需要。
        for x in &mut self.index {
            while let Some(&v) = x.front() {
                let p = &self.paths[(v >> 48) as usize % self.paths.len().max(1)];
                if v != UNTRACKED && (v & 0xffff_ffff_ffff) >= p.oldest && x.len() < 2 * RING as usize {
                    break;
                }
                x.pop();
            }
        }
    }

    fn all_idle(&mut self, t: f64) {
        for &i in &self.order[..self.ready] {
            let p = &mut self.paths[i as usize];
            if p.idle_since == 0.0 {
                p.idle_since = t;
            }
        }
    }

    /// 把待发的包分给各承载；返回下一次应当醒来的时间。
    fn dispatch(&mut self, t: f64, heap: &mut Heap, out: &mut impl Outlet) -> f64 {
        if self.stalled(t) {
            if t > self.gap_probe {
                self.gap_probe = t + self.rng.range(0.1, 0.3);
                let list: Vec<u16> = self.order.iter().copied().take(4).collect();
                for i in list {
                    self.probe(t, i, out);
                }
            }
            return self.gap_probe;
        }
        // 有很多条承载时，一条满了就换下一条，每条都不必多排；排队短，各条到达的先后才接近。
        let many = self.ladder.n.min(self.ready) >= 4;
        let (add, least) = if many { (0.003, 2.0 * PKT) } else { (0.01, 4.0 * PKT) };
        let (n, ahead) = (self.ladder.n.max(1 + self.fade.is_some() as usize).min(self.ready), if many { AHEAD } else { QUANTUM });
        let cap = self.tuning.cap;
        let offer = |p: &Path, i: u16, out: &dyn Fn(u16) -> bool, wake: &mut f64, early: f64| -> Option<i64> {
            if !p.live() {
                return None;
            }
            if p.trial && p.credit <= 0.0 {
                *wake = wake.min(t + 0.01);
                return None;
            }
            // 允许稍微提前发送，把相邻的包攒成一批。
            if p.next_send > t + early {
                *wake = wake.min(p.next_send);
                return None;
            }
            // 在途上限：带宽估计至少滞后一个往返，没有上限时启动阶段会一次冲掉几个 BDP。
            // 承载多时不缺带宽，重新探测要温和：在途 2.5 倍会在最后一步冲出 1.5 个 BDP 的队列，
            // 冲满中间链路的缓冲；1.5 倍最多只排半个 BDP。
            let k = cap[2 * many as usize + !p.tide.startup as usize];
            // 丢了的包要等后面的得到确认才知道，这段时间一直占着在途额度。不给它们留出来，丢两成时每条都发不满，
            // 估计又跟着降，越来越低。
            let lost = if many { LINGER * p.tide.p0 } else { 0.0 };
            if p.inflight > p.tide.b * (k * p.base() + add + lost) + (p.tide.b * add).clamp(least, 64.0 * PKT) {
                *wake = wake.min(t + 0.001);
                return None;
            }
            if p.reliable && !out(i) {
                *wake = wake.min(t + 0.001);
                return None;
            }
            Some(((p.next_send.max(t - 0.004) + p.owd) * 1e9) as i64)
        };
        let (mut wake, mut ready) = (f64::INFINITY, false);
        let mut run: Option<(u16, u32)> = None; // 正在连发的承载，已连发的包数
        loop {
            // 修复包本来就发得很密时，提前补发只会多费算力；间隔超过一毫秒，或源数据已经停顿，才值得补。
            let lull = self.fec.rho * self.used < PKT / 0.001 || t - self.last_src > LULL;
            if self.gate > t + QUANTUM {
                // 被总速率压住时，各承载都算没有喂满，不影响它们的带宽估计。
                self.all_idle(t);
                return self.gate;
            }
            let owed = self.fec.w > 0 && self.next_sid() > self.fec.from.max(self.src.base());
            let due = owed && self.credit >= 1.0;
            // 没有要发的数据时不必挑选承载。
            if self.rtx.is_empty() && self.queue.is_empty() && !due && !(owed && lull && self.credit + self.spare >= 1.0) {
                self.all_idle(t);
                return f64::INFINITY;
            }
            // 在有发送额度的承载中，选预计最早到达的一条。只在开头查一遍，之后用堆维护。
            if !ready {
                ready = true;
                for &i in &self.order[..n] {
                    heap.extend(offer(&self.paths[i as usize], i, &|i| out.room(i), &mut wake, QUANTUM).map(|x| Reverse((x, i))));
                }
            }
            // 源包在同一条承载上连发几个，才能合成一次系统调用；修复包更长，另走一条，也避免同时丢失。
            let plain = self.rtx.is_empty() && !due && !self.queue.is_empty();
            let mut count = 0;
            let path = match run {
                Some((i, n)) if plain || heap.is_empty() => {
                    (run, count) = (None, n);
                    i
                }
                _ => match heap.pop() {
                    Some(Reverse((_, i))) => i,
                    None => return wake,
                },
            };
            let bytes;
            if let Some(sid) = self.rtx.pop_front() {
                let mut m = std::mem::take(&mut self.scratch);
                m.clear();
                if let Some(k) = self.src.get_mut(sid).filter(|k| !k.sym.is_vacant() && k.sym.len() < self.paths[path as usize].conf.mtu + 6) {
                    m.push(RTX);
                    m.extend_from_slice(&(sid as u32).to_be_bytes()[1..]);
                    m.extend_from_slice(frame(&k.sym));
                    k.t = k.t.max(t); // 重传也可能丢，历史从这时起重新计时
                }
                if m.is_empty() {
                    if let Some(k) = self.src.get_mut(sid) {
                        k.rtx = t;
                    }
                    self.scratch = m;
                    heap.extend(offer(&self.paths[path as usize], path, &|i| out.room(i), &mut wake, QUANTUM).map(|x| Reverse((x, path))));
                    continue;
                }
                if let Some(k) = self.src.get_mut(sid) {
                    k.rtx = t;
                }
                self.st.sent_rtx += 1;
                self.resent = t;
                bytes = self.track(t, path, 1, sid, &m, out);
                self.scratch = m;
            } else if due || (owed && lull && self.queue.is_empty()) {
                // 队列已空时，提前发出修复包：带宽本来就闲着，缺包能更早恢复。
                if self.credit >= 1.0 {
                    self.credit -= 1.0;
                } else {
                    self.spare = (self.spare + self.credit - 1.0).max(0.0);
                    self.credit = 0.0;
                }
                bytes = self.repair(t, path, out);
            } else if let Some(pkt) = self.dequeue(t) {
                self.last_src = t;
                let p = &self.paths[path as usize];
                if pkt.len() - 2 > p.conf.mtu {
                    // 路径刚变窄，排在前面的大包放不下；内层随后会收到“需要分片”的通知。
                    self.queue.dropped += 1;
                    heap.extend(offer(p, path, &|i| out.room(i), &mut wake, QUANTUM).map(|x| Reverse((x, path))));
                    continue;
                }
                // 低速承载上，一个满长包光发送就要十几毫秒。TCP 握手包很短，内层会把时延底数测得过低，
                // 误以为随后的满长包在排队而提早退出快速增长。把握手包补到满长，时延底数就准了。
                let pad = p.tide.b * 0.004 < PKT && is_syn(frame(&pkt));
                let sid = self.next_sid();
                debug_assert_eq!(sid, self.src.end());
                self.credit += self.fec.rho;
                self.spare = (self.spare + self.fec.room).min(self.fec.tail);
                self.st.sent_source += 1;
                self.st.inner_tx += pkt.len() as u64 - 2;
                bytes = if pad {
                    let mut long = frame(&pkt).to_vec();
                    long.resize(p.conf.mtu.max(long.len()), 0);
                    self.track(t, path, 0, sid, &long, out)
                } else {
                    self.track(t, path, 0, sid, &pkt[2..], out)
                };
                self.src.push(Src { sym: pkt, t, rtx: 0.0 });
            } else {
                self.all_idle(t);
                return f64::INFINITY;
            }
            self.gate = self.gate.max(t - 0.002) + bytes / self.limit;
            let p = &mut self.paths[path as usize];
            // 有数据却没按时发出（线程被调度走）时，可以补发 4 ms；空闲之后只补 1 ms。
            let late = if p.idle_since > 0.0 { 0.001 } else { (p.srtt / 5.0).min(0.004) };
            if p.idle_since > 0.0 {
                p.settle_idle(t);
                p.idle_since = 0.0;
            }
            p.next_send = p.next_send.max(t - late) + bytes / (p.tide.gain() * p.tide.b);
            let p = &self.paths[path as usize];
            if plain && count + 1 < self.tuning.run && run.is_none() && offer(p, path, &|i| out.room(i), &mut wake, ahead).is_some() {
                run = Some((path, count + 1));
            } else if let Some(x) = offer(p, path, &|i| out.room(i), &mut wake, QUANTUM) {
                heap.push(Reverse((x, path)));
            }
        }
    }

    /// 编码并发出一个修复包。
    fn repair(&mut self, t: f64, path: u16, out: &mut impl Outlet) -> f64 {
        // 各子码轮流：e 取本子码中最新的一个包。
        let stride = self.fec.stride as u64;
        self.turn = (self.turn + 1) % stride;
        let top = self.next_sid() - 1;
        // 窗口突然变大时，最旧的历史可能已经归还，只编码仍保留着的部分。
        let from = self.edge.max(self.fec.from).max(self.src.base()).min(top);
        let e = top.saturating_sub((top + stride - self.turn) % stride).max(from);
        let w = (self.fec.w as u64).min((e - from) / stride + 1);
        let plan = Plan { seed: self.pn[1], e, w, stride, gap: self.fec.gap(w, self.used) };
        let mut m = std::mem::take(&mut self.scratch);
        m.clear();
        m.extend_from_slice(&plan.head());
        let src = &self.src;
        wwg_fec::encode(self.gf, plan, |sid| src.get(sid).map_or(&[], |k| &k.sym[..]), &mut m);
        self.st.sent_repair += 1;
        let bytes = self.track(t, path, 1, NONE, &m, out);
        self.scratch = m;
        bytes
    }

    // ------------------------------------------------------------ 确认

    pub fn on_feedback(&mut self, t: f64, m: &[u8]) {
        let Some((head, body)) = m.split_at_checked(11) else { return };
        let load = head[1];
        let base = u64::from_be_bytes(head[2..10].try_into().unwrap()) as f64 * 1e-6;
        self.peer_busy = (load as f64 / 250.0).min(1.0);
        self.behind |= load == 255;
        self.newest.resize(self.paths.len(), 0.0);
        let mut left = CONFIRMS;
        for e in body.as_chunks::<7>().0.iter().take(head[10] as usize) {
            let v = u32::from_be_bytes(e[..4].try_into().unwrap());
            let at = base - u16::from_be_bytes([e[5], e[6]]) as f64 * 1e-5;
            let class = (v >> 31) as usize;
            let next = self.pn[class];
            let first = expand(next, v as u64 & 0x7fff_ffff, 31);
            for pn in held(&self.index[class], first..first + e[4] as u64 + 1, &mut left) {
                // 发送记录分散在各承载的队列里，提前几条取来。
                if let Some(&v) = self.index[class].get(pn + 6).filter(|&&v| v != UNTRACKED) {
                    let p = &self.paths[(v >> 48) as usize];
                    if let Some(rec) = (v & 0xffff_ffff_ffff).checked_sub(p.oldest).and_then(|k| p.log.get(k as usize)) {
                        wwg_base::prefetch_write((rec as *const Rec).cast(), 1);
                    }
                }
                self.confirm(class, pn, at);
            }
        }
        for i in std::mem::take(&mut self.touched) {
            let newest = std::mem::take(&mut self.newest[i as usize]);
            let p = &mut self.paths[i as usize];
            let x = t - newest;
            // 最小单向时延只看最近 5 到 10 秒，线路变化或异常样本会自动过期。
            if t > p.min_until {
                if p.min_until > 0.0 && p.next_min.is_finite() {
                    p.min_owd = p.next_min;
                }
                p.next_min = f64::INFINITY;
                p.min_until = t + 5.0;
            }
            p.srtt = if p.known() { p.srtt * 0.95 + x * 0.05 } else { x };
            p.min_rtt = p.min_rtt.min(x);
            p.alive(t, newest);
            p.tide.settle(p.srtt);
            // 启动时不等一整轮的统计：链路一直在排队，说明已经到顶，这段时间的到达速率就是带宽。
            // 等到下一轮才停，往返 200 ms 时会冲掉半个 BDP，内层要停顿近一秒。
            let (from, to, bytes, n) = p.rise;
            if p.tide.startup && !p.tide.many && n >= 64 && to - from > (p.min_rtt / 8.0).max(0.01) {
                p.tide.crest(bytes / (to - from));
            }
        }
        self.sweep(t);
    }

    /// 一个包得到确认；at 是对端时钟下的到达时刻。
    fn confirm(&mut self, class: usize, pn: u64, at: f64) {
        let Some(&v) = self.index[class].get(pn).filter(|&&v| v != UNTRACKED) else { return };
        let i = (v >> 48) as usize;
        let p = &mut self.paths[i];
        let Some(rec) = (v & 0xffff_ffff_ffff).checked_sub(p.oldest).and_then(|k| p.log.get_mut(k as usize)) else { return };
        if rec.done {
            return;
        }
        rec.done = true;
        let Rec { t, round, bytes, sid, .. } = *rec;
        self.echo = self.echo.max(t);
        if bytes > BIG {
            p.big_lost = 0;
        }
        if sid != NONE {
            // 对端已收到，不会再要求重传；出了编码窗口就立即归还。
            if let Some(k) = self.src.get_mut(sid) {
                k.t = 0.0;
                if sid < self.edge {
                    k.sym = Buf::default();
                }
            }
        }
        p.inflight -= bytes;
        p.open -= 1;
        self.ladder.acked += bytes;
        self.ladder.count += 1.0;
        let new = &mut self.newest[i];
        if *new == 0.0 {
            self.touched.push(i as u16);
        }
        *new = new.max(t);
        let owd = at - t;
        p.next_min = p.next_min.min(owd);
        p.min_owd = p.min_owd.min(owd);
        p.owd = if p.owd == 0.0 { owd } else { p.owd.max(owd) };
        let q = owd - p.min_owd;
        self.st.wait_link.0 += q;
        self.st.wait_link.1 += 1.0;
        if p.tide.startup && !p.tide.many {
            if q < p.rising() {
                p.rise = (at, at, 0.0, 0);
            } else {
                p.rise = (p.rise.0, p.rise.1.max(at), p.rise.2 + bytes, p.rise.3 + 1);
            }
        }
        if let Some(r) = p.tide.round(round) {
            r.acked += 1;
            r.bytes += bytes;
            r.first = r.first.min(at);
            r.last = r.last.max(at);
            r.qsum += q;
        }
    }

    pub fn on_nack(&mut self, t: f64, m: &[u8]) {
        let Some((head, map)) = m.split_at_checked(8) else { return };
        let base = be40(&head[1..]);
        let map = &map[..map.len().min(u16::from_be_bytes([head[6], head[7]]) as usize)];
        let mut fresh = false;
        for (i, b) in map.iter().enumerate().filter(|x| *x.1 != 0) {
            for j in (0..8).filter(|j| b >> j & 1 != 0) {
                let sid = base + (i * 8 + j) as u64;
                let Some(k) = self.src.get_mut(sid) else { continue };
                if k.rtx == 0.0 {
                    fresh = true;
                } else if t - k.rtx < 1.2 * self.srtt + 0.015 {
                    continue;
                }
                k.rtx = f64::INFINITY;
                self.rtx.push_back(sid);
                // 线路有丢包时重传也可能丢，而再丢一次就要多等一个多往返，所以多发几份；没有丢包时不必。
                // 一次要补几千个时，每个都发五份会占满带宽几百毫秒，新的数据全部停下；这时宁可少数再等一个往返。
                let most = if self.rtx.len() > CROWD { 1 } else { self.again.len() };
                let extra = if self.fec.on { self.fec.copies.min(most) } else { 0 };
                for (k, q) in self.again[..extra].iter_mut().enumerate() {
                    q.push_back((t + (k + 1) as f64 * 0.003, sid));
                }
            }
        }
        // 几百条承载时总有几条正拥塞，看过半的带宽是否拥塞，否则冗余永远加不上去。
        let (jam, all) = self.live().fold((0.0, 0.0), |a, p| (a.0 + p.tide.b * p.tide.crowded as u8 as f64, a.1 + p.tide.b));
        if fresh && jam <= 0.5 * all {
            self.fec.missed(t, self.srtt);
        }
    }

    // ------------------------------------------------------------ 状态

    pub fn stats(&self, st: &mut Stats) {
        *st = self.st.clone();
        st.dropped = self.queue.dropped;
        (st.fec, st.rho, st.window, st.stride) = (self.fec.on, self.fec.rho, self.fec.w, self.fec.stride);
        (st.srtt, st.min_rtt) = (self.srtt, self.base);
        for p in self.live() {
            st.capacity += p.tide.b;
            st.floor += p.tide.b * p.tide.p0;
            st.active += 1;
        }
        st.floor /= st.capacity.max(1.0);
        st.inflight = self.paths.iter().filter(|p| p.used && !p.dead).map(|p| p.inflight).sum();
        (st.ready, st.want, st.queued) = (self.ready, self.want(), self.queue.bytes);
    }
    pub fn path_stats(&self, id: u16) -> Option<PathStats> {
        let p = self.paths.get(id as usize).filter(|p| p.used)?;
        Some(PathStats {
            active: p.live(),
            dead: p.dead,
            srtt: p.srtt,
            min_rtt: p.base(),
            queue: p.queue(),
            rate: p.tide.b,
            floor: p.tide.p0,
            startup: p.tide.startup,
            inflight: p.inflight,
            heard: p.heard,
            proof: p.proof,
            died: if p.dead { p.died } else { f64::INFINITY },
            last_rx: p.last_rx,
            hole: p.big_lost >= 10,
        })
    }
    /// 想要多少条可用的承载。
    pub fn want(&self) -> usize {
        self.ladder.want.max(self.ladder.n)
    }
    pub fn spare(&self, t: f64) -> Vec<u16> {
        // 每组至少留一条；只清理为了增加带宽而多开的。
        let mut seen: Vec<u32> = vec![];
        let mut out = vec![];
        for &i in &self.order {
            let p = &self.paths[i as usize];
            if !seen.contains(&p.conf.group) {
                seen.push(p.conf.group);
            } else if p.off && t - p.off_since > 60.0 && t - p.last_rx > 60.0 {
                out.push(i);
            }
        }
        out
    }
}

/// 判定这条承载上丢了哪些包，返回个数。
/// 停发前的最后几个包丢了，对端要等到后面某个策略包到达才知道有它们，那时可能已经过了两三个往返；停发后来往的包又很少，
/// 请求也可能接连丢失。所以这时丢的包，历史一直留到对端不再要为止（当作 until 那一刻发出的）。一直在发时没有这个问题，
/// 不必多占内存。
fn settle(p: &mut Path, src: &mut Seq<Src>, t: f64, until: Option<f64>) -> u64 {
    p.sweep(t, |sid| {
        if let Some(until) = until
            && let Some(k) = src.get_mut(sid).filter(|k| k.t > 0.0)
        {
            k.t = until;
        }
    })
}
/// 从对端报来的一段包号里去掉没有记录的：没发过的，早就有结论的。left 是这一帧还可以查找多少个。
fn held(index: &Seq<u64>, r: Range<u64>, left: &mut u64) -> Range<u64> {
    let from = r.start.max(index.base());
    let to = r.end.min(index.end()).min(from + *left).max(from);
    *left -= to - from;
    from..to
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn confirms_only_what_is_held() {
        let mut index = Seq::at(100);
        (0..50).for_each(|_| index.push(0));
        let mut left = 60;
        assert_eq!(held(&index, 0..100, &mut left), 100..100);
        assert_eq!(held(&index, 500..756, &mut left).count(), 0);
        assert_eq!(left, 60);
        assert_eq!(held(&index, 0..256, &mut left), 100..150);
        assert_eq!(held(&index, 120..376, &mut left), 120..130);
        assert_eq!(held(&index, 120..376, &mut left).count(), 0);
    }
}
