//! 承载数自适应：按实测速率决定同时用几条承载。规则见规范 8.5 节。
use crate::PKT;
use crate::send::Sender;

/// 第一次增加时至少开到几条。
const OPEN: usize = 4;
/// 余量过大持续多少秒后收回一部分。
const CALM: f64 = 3.0;

#[derive(Clone, Copy, PartialEq, Debug)]
enum Trial {
    Rate, // 减少条数，看会不会变慢
    Loss, // 减少条数，看丢包会不会变少
    Grow, // 增加条数，看会不会变快
    Few,  // 用得正满时也不时少用三分之一：单条速率可能一开始就估低了，瓶颈其实是共用的
}

#[derive(Clone, Copy, Debug, Default)]
struct Span {
    t: f64,
    acked: f64,
    count: f64,
    lost: f64,
    full: f64, // 期内喂满的时间
}

#[derive(Debug)]
pub struct Ladder {
    max: usize,
    pub n: usize,              // 当前启用的条数
    pub want: usize,           // 想要的条数，可能还没有这么多可用的承载
    asked: f64,                // 从何时起可用的承载不够；0 为够用
    pub unit: f64,             // 喂满时单条承载的送达速率，取近期最大值，字节每秒
    full: f64,                 // 从何时起一直喂满；0 表示没有喂满
    since: f64,                // 上次改变条数的时间
    pub mark: (f64, f64, f64), // 测量窗口起点：时间、已送达字节、平均空闲时间（NaN 表示条数刚变过）
    tx: f64,                   // 测量窗口起点时已发出的字节
    apart: bool,               // 几条加起来远超过单条：各有各的瓶颈，可以放心提前增加
    pub acked: f64,
    pub count: f64,
    retry: f64, // 此前不再增加
    pause: f64,
    before: usize, // 上次改变之前的条数
    prove: bool,   // 单条速率刚被证明估高了：再加条数时要看到变快才保留
    span: Span,
    trial: Option<(Trial, usize, f64, f64)>, // 正在试行的改变：原因，原条数、原速率、原丢包率
    floor: f64,                              // 与条数无关的线路丢包率
    basis: f64,                              // 上面这个值是从多少个包得出的
    keep: f64,                               // 此前不再试减
    look: f64,                               // 此前不再试 Few
    gap: f64,
    calm: f64, // 从何时起余量一直过大
    flapped: f64,
    top: f64,  // 近期（约 20 秒内）持续达到过的最高总速率，减少条数时以它为准
    pace: f64, // 最近几个往返的平均速率
    hot: f64,  // 最近一次有一端算力接近用满的时间
}

impl Ladder {
    pub fn new(max: usize) -> Ladder {
        Ladder {
            max: max.max(1),
            n: 1,
            want: 1,
            asked: 0.0,
            unit: 0.0,
            full: 0.0,
            since: 0.0,
            mark: (0.0, 0.0, 0.0),
            tx: 0.0,
            apart: false,
            acked: 0.0,
            count: 0.0,
            retry: 0.0,
            pause: 10.0,
            before: 1,
            prove: false,
            span: Span::default(),
            trial: None,
            floor: 0.0,
            basis: 0.0,
            keep: 0.0,
            look: 0.0,
            gap: 10.0,
            calm: 0.0,
            flapped: 0.0,
            top: 0.0,
            pace: 0.0,
            hot: 0.0,
        }
    }
    /// 试减成功，说明再加也没有用：一段时间内不再增加，每次加倍，最长 10 分钟。
    fn block(&mut self, t: f64) {
        self.retry = t + self.pause;
        self.pause = (self.pause * 2.0).min(600.0);
    }
    /// 试减之后变慢了，证明现在的条数都有用：一段时间内不必再试 Few。丢包没有跟着减少的话，就是线路本来的丢包，
    /// 也不必为它专门试一次。
    fn useful(&mut self, t: f64, loss: f64, before: f64) {
        (self.retry, self.pause) = (0.0, 10.0);
        self.look = t + self.gap;
        self.gap = (self.gap * 2.0).min(600.0);
        if loss >= 0.9 * before {
            (self.floor, self.basis) = (self.floor.max(loss), self.basis.max(1e3));
        }
    }
    /// 正在等补开的承载，或者刚增加过：排队是暂时的。这时丢包会让内层的慢启动提前结束，之后只能慢慢加速。
    pub fn growing(&self, t: f64, srtt: f64) -> bool {
        self.asked != 0.0 && t - self.asked < 1.0 || self.n > self.before && t - self.since < 4.0 * srtt
    }
    fn restart(&mut self, t: f64) {
        (self.trial, self.full) = (None, 0.0);
        self.mark = (t, self.acked, f64::NAN);
    }
}

impl Sender {
    pub fn adapt(&mut self, t: f64) {
        let s = self;
        if s.ladder.max == 1 {
            return;
        }
        // 测试用：不停地把承载停用再启用，此时在途的包必须照常确认。
        if s.tuning.flap > 0.0 && s.ladder.n > 1 && t - s.ladder.flapped > s.tuning.flap {
            s.ladder.flapped = t;
            let (n, b, idle) = (s.ladder.n, 0.9 * s.ladder.unit, s.ladder.mark.2);
            s.enable(n / 2, t, b);
            s.enable(n, t, b);
            s.ladder.mark.2 = idle; // 条数没有变，不耽误判断是否喂满
            return;
        }
        // 换路过渡期间，或成片承载刚失效时，速率说明不了条数是否合适。可用的承载少了，
        // 上层会按 want 补开。几百条中偶尔有一两条短暂失去回音很平常，不影响判断。
        let dead = s.paths.iter().filter(|p| p.used && p.dead && t - p.died < 5.0).count();
        if s.ready == 0 || dead * 10 > s.ladder.n || s.changing() {
            // 试减到一半被打断，得不出结论，恢复原来的条数。
            if let Some((_, n, ..)) = s.ladder.trial.filter(|x| x.0 != Trial::Grow && x.1 > s.ladder.n) {
                (s.ladder.before, s.ladder.n, s.ladder.since) = (s.ladder.n, n, t);
                s.enable(n, t, 0.9 * s.ladder.unit);
            }
            return s.ladder.restart(t);
        }
        if s.ready < s.ladder.n {
            if t - s.ladder.since > 5.0 {
                s.ladder.n = s.ready;
                s.ladder.since = t;
            }
            return s.ladder.restart(t);
        }
        // 刚减少条数时，停用的承载上还有在途数据，这段时间的速率不能算在留下的承载上。
        let settle = s.ladder.before > s.ladder.n && t - s.ladder.since < 2.0 * s.srtt;
        let dt = t - s.ladder.mark.0;
        if !settle && dt < (0.5 * s.srtt).max(0.02) || (s.ladder.acked - s.ladder.mark.1 < 16.0 * PKT && dt < 0.25) {
            return;
        }
        let (mut live, mut idle, mut queued) = (0.0, 0.0, 0.0);
        for p in s.paths.iter().filter(|p| p.live()) {
            live += 1.0;
            idle += p.idle_total + if p.idle_since > 0.0 { t - p.idle_since } else { 0.0 };
            // 链路上有明显排队，也说明这条承载已经用满。
            queued += (p.known() && p.queue() > 0.25 * p.min_rtt + 3.0 * PKT / p.tide.b) as u8 as f64;
        }
        idle /= f64::max(live, 1.0);
        let (ready, srtt, probing, tx) = (s.ready, s.srtt, s.probing, s.st.wire_tx as f64);
        let l = &mut s.ladder;
        // 确认要晚一个往返才回来，所以内层加速时，发送速率比确认速率高出的倍数，正是它一个往返里长大的倍数。
        let sent = std::mem::replace(&mut l.tx, tx);
        let rate = (l.acked - l.mark.1) / dt;
        // 条数刚变时，空闲时间的基准不同，这一段不判断是否喂满。
        let gap = if l.mark.2.is_nan() { 1.0 } else { (idle - l.mark.2) / dt };
        let full = gap < 0.1 || (gap < 0.5 && queued > 0.7 * live);
        l.mark = (t, l.acked, idle);
        l.pace += (rate - l.pace) * (dt / (4.0 * srtt)).min(1.0);
        let speed = (tx - sent) / dt * (1.0 - l.floor);
        let rise = if rate > 0.0 { (speed / rate).clamp(1.0, 2.0) } else { 1.0 };
        if settle {
            l.full = 0.0;
            return;
        }
        l.unit *= (-dt / 300.0).exp();
        if !full {
            l.full = 0.0;
        } else if l.full == 0.0 {
            l.full = t;
        } else if l.unit == 0.0 && !probing {
            // 还在加速时，速率只反映加速到了哪里，不是单条的上限。
            l.unit = rate / l.n as f64;
        }
        if l.unit == 0.0 {
            // 流量刚起来就先备好几条，等到需要时立即能用。只收发过一点数据的不必。
            if l.want == 1 && l.acked > 15e3 && rate > 30e3 {
                l.want = OPEN.min(l.max);
                // 内层刚起步，这时少用几条去试探，会让它提前停止加速；先跑稳再说。
                l.look = t + l.gap;
            }
            return;
        }
        let need = rate / l.unit; // 相当于几条喂满的承载
        // 内层正在加速时，按再过一个往返的速率准备；等确认速率上来再加，它已经撞上限、停止加速了。
        // 瓶颈是共用的话，这样会一下子开出几十条，各自按单条的上限发，冲出大量丢包。所以要先见过几条加起来确实快得多。
        l.apart |= need > 2.0;
        let ramp = rise > 1.3 && l.apart;
        let soon = if ramp { speed * rise / l.unit } else { need };
        // 一段较长的观察期内的平均速率、丢包率和喂满时间的比例；条数一变就重新开始。
        // 已确认和已丢都按包数算，回程的包很小，不能用字节数折算。
        let now = Span { t, acked: l.acked, count: l.count, lost: s.st.lost as f64, full: 0.0 };
        if l.span.t <= l.since {
            l.span = now;
        }
        l.span.full += dt * full as u8 as f64;
        let age = t - l.span.t;
        // 只算已有结论的包；一条流结束时，刚发出的包还没有结论。
        let (gone, good) = (now.lost - l.span.lost, now.count - l.span.count);
        let loss = gone / (gone + good).max(1.0);
        let ripe = age > (6.0 * srtt).max(0.5) && good > 300.0;
        let (mean, busy) = ((l.acked - l.span.acked) / age.max(1e-3), l.span.full / age.max(1e-3));
        let mut want = l.n;
        let steady = full && t - l.full.max(l.since) > (4.0 * srtt).max(0.3);
        // 单条很慢时多留几条：下一条连接的首批突发若全挤在一条上，会立刻排队上百毫秒。
        let least = ((s.tuning.keep / l.unit).ceil() as usize).clamp(1, l.n);
        if ripe && busy > 0.7 && l.trial.is_none() {
            // 只用较长时间的平均值：确认会成批到达，短窗口能把单条速率高估近一倍。
            l.unit = l.unit.max(mean / l.n as f64);
        }
        // 每条都达到了单独使用时的速率，说明没有共用的瓶颈；只有一条时也谈不上共用。这时的丢包都是线路本来的，
        // 先记下来。不记的话，丢包率高的线路上一增加承载，就会以为丢包是自己挤出来的，又减回一条。
        if let Some(p) = s.paths.iter().find(|p| p.live() && l.n == 1 && l.trial.is_none()) {
            let all: f64 = p.tide.pd.iter().map(|x| x.1).sum();
            if all >= 30.0 && l.basis <= all {
                (l.floor, l.basis) = (p.tide.p0, all);
            }
        } else if ripe && mean > 0.7 * l.unit * l.n as f64 {
            let all = (gone + good).min(1e4);
            l.floor += (loss - l.floor) * all / (all + l.basis);
            l.basis = (l.basis + all).min(1e4);
        }
        // 两边都是抽样得来的，相差在误差以内不算数。
        let most = loss.max(l.floor);
        let error = (most * (1.0 - most) * (1.0 / l.basis.max(30.0) + 1.0 / good.max(30.0))).sqrt();
        let excess = loss - l.floor - 2.0 * error;
        let jam = excess > 0.08 && busy > 0.2;
        // 内层流的速率会短暂下跌，跌的时候照当时的速率减条数会减得太多，每次再以跌后的速率为准，
        // 就会越减越少。因此减多少、减后有没有变慢，都和近期持续达到过的最高速率比。
        l.top *= (-dt / 20.0).exp();
        if ripe && age > 1.0 {
            l.top = l.top.max(mean);
        }
        // 有一端算力快用满时，速率由算力决定，看不出条数是不是多了；这时减条数只会白白中断一次。
        if s.busy.max(s.peer_busy) > 0.8 {
            l.hot = t;
        }
        // 单个窗口的速率忽高忽低，和它比会得出错误的结论。
        let top = l.top.max(l.pace).max(if age > 4.0 * srtt { mean } else { 0.0 });
        let fit = ((1.25 * top / l.unit).ceil() as usize).clamp(1, l.n);
        let asked = std::mem::take(&mut l.asked); // 还要接着等时再写回去
        if let Some((why, n0, rate0, loss0)) = l.trial {
            // 正在试用另一种条数，看结果再决定保留还是恢复。
            let sure = ripe && age > 1.0;
            match why {
                Trial::Few if ripe => {
                    l.trial = None;
                    if busy > 0.5 && mean < 0.85 * rate0 {
                        want = n0;
                        l.useful(t, loss, loss0);
                    } else {
                        (l.gap, l.retry) = (10.0, l.retry.max(t + 5.0));
                    }
                }
                Trial::Grow if sure => {
                    l.trial = None;
                    if busy > 0.3 && mean < 1.15 * rate0 {
                        want = n0; // 加了条数却没有变快，退回去
                        l.apart = false;
                        l.block(t);
                    }
                }
                // 丢包少了，速率也掉了：可能是共用的瓶颈，剩下的承载还没来得及补上，再等等看；
                // 也可能是每条各自刚起步时冲出来的丢包，那样等多久都补不上。
                Trial::Loss
                    if age > (4.0 * srtt).max(0.25) && good > 1000.0 && (loss >= 0.9 * loss0 || l.pace > 0.8 * rate0 || age > (20.0 * srtt).max(1.5)) =>
                {
                    l.trial = None;
                    if loss < 0.9 * loss0 && l.pace > 0.8 * rate0 {
                        // 条数少了，丢包也少了：瓶颈是共用的，原来的丢包是自己造成的。
                        l.apart = false;
                        l.block(t);
                        // 这些丢包可能已被各承载记成随机丢包，不清掉它们就不会降速。
                        for p in s.paths.iter_mut().filter(|p| p.live()) {
                            p.tide.pd.clear();
                            p.tide.p0 = p.tide.p0.min(l.floor);
                        }
                    } else {
                        l.keep = t + 10.0;
                        want = n0;
                        l.useful(t, loss, 0.0);
                    }
                }
                Trial::Rate if ripe => {
                    l.trial = None;
                    if busy > 0.5 && mean < 0.5 * (1.0 + l.n as f64 / n0 as f64) * rate0 {
                        // 减少条数后明显变慢：单条速率估高了，恢复原来的条数。
                        l.unit = mean / l.n as f64;
                        want = n0;
                        l.useful(t, loss, loss0);
                        (l.keep, l.prove) = (t + l.pause, true);
                    } else {
                        l.block(t);
                    }
                }
                _ => {}
            }
        } else if ripe && jam && t > l.keep && (age > if l.n > OPEN { 2.0 } else { 0.8 } || excess > 0.25) && l.n > 1 {
            // 内层起步的一两秒里，各承载自己会短暂冲出丢包，流控随后就会收住；持续两秒才算数。
            // 总丢包明显高于已知的线路丢包：可能是条数太多，挤爆了共用的瓶颈。
            l.trial = Some((Trial::Loss, l.n, mean, loss));
            want = if excess > 0.2 { l.n.div_ceil(4) } else { l.n.div_ceil(2) };
        } else if steady && !probing && age > (20.0 * srtt).max(1.5) && t - l.hot > 2.0 && t > l.keep && top / l.unit < 0.6 * l.n as f64 && fit < l.n {
            l.trial = Some((Trial::Rate, l.n, top, loss));
            want = fit;
        } else if t >= l.retry && s.busy < 0.95 && soon > if l.apart || l.n == 1 { 0.5 } else { 0.7 } * l.n as f64 && !(jam && good > 100.0 && l.n > 1) {
            want = ((4.0 * soon).ceil() as usize).max(OPEN).clamp(l.n, l.max);
            if !l.apart {
                // 还不知道是不是各有各的瓶颈，只加一倍。家用宽带多半是共用的，一次开四条，每条都按单条的速率发，
                // 会冲掉一大半。
                want = want.min(2 * l.n);
            }
            let prove = l.pause > 10.0 || l.prove;
            if prove {
                // 曾经确认过瓶颈是共用的：再试时只加一倍，并且要看到变快才保留。
                want = want.min(2 * l.n);
            }
            // 可用的承载不够：请上层补开，稍等一下再一起启用；五秒还一条也开不出来，一分钟后再试。
            l.want = if ramp && want > OPEN && !prove { (4 * want).min(l.max) } else { want };
            if want > ready {
                let wait = if asked == 0.0 { 0.0 } else { t - asked };
                want = l.n;
                if wait < (4.0 * srtt).max(0.3) && ready < if ramp { l.n + 1 } else { 2 * l.n } || ready <= l.n && wait < 5.0 {
                    l.asked = t - wait;
                } else if ready > l.n {
                    want = ready;
                } else {
                    l.retry = t + 60.0;
                }
            }
            if want > l.n && prove {
                l.prove = false;
                l.trial = Some((Trial::Grow, l.n, mean, loss));
            }
        } else if ripe && age > 1.5 && busy > 0.7 && l.n > OPEN && t > l.look && t - l.hot > 2.0 {
            l.trial = Some((Trial::Few, l.n, l.top, loss));
            want = (2 * l.n).div_ceil(3).max(OPEN);
        }
        if ripe && want == l.n && age > 2.0 {
            // 线路丢包变小时，让基准慢慢跟着降。
            l.floor += (loss.min(l.floor) - l.floor) * 0.2;
            l.span = now;
        }
        // 余量长期过大时收回一部分。
        // 条数少，每条分到的包就多，能合成更大的批次，两端的 CPU 和内存都更省。
        if need * 5.0 > l.n as f64 {
            l.calm = t;
        } else if t - l.calm > CALM && !full && l.trial.is_none() {
            want = ((3.5 * need).ceil() as usize).clamp(least, l.n);
            l.calm = t;
        }
        if want != l.n {
            l.want = if want < l.n { want } else { l.want.max(want) };
            (l.before, l.n, l.since) = (l.n, want, t);
            l.mark.2 = f64::NAN;
            let b = 0.9 * l.unit;
            s.enable(want, t, b);
        }
    }
}
