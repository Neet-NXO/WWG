//! 即时指标，和控制台要求的测速。没有人看、没有在测时，这里没有要做的事，也不设定时器。
use super::*;
use crate::test::Report;
use wwg_control::live::{LinkState, Outcome, Reporter, Sample, Trial};
use wwg_proto::wire::Control as Frame;

/// 隔这么久取一次测速的过程。
const PULL: f64 = 0.1;
/// 测速之前最多用这么久连上对方，秒。
const REACH: f64 = 12.0;

/// 控制台有人在看。
pub(super) struct Watch {
    until: f64,
    next: f64,
    last: Reporter,
}
/// 正在执行的测速。
pub(super) struct Running {
    trial: Trial,
    peer: PeerId,
    /// 还没有连上对方时，最迟等到什么时候；开始测以后为空。
    wait: Option<f64>,
    next: f64,
    /// 上一次没有看到测试：刚做完，结果可能还在路上。
    missed: bool,
}

impl Node {
    pub(super) fn on_watch(&mut self, t: f64, secs: u32, full: bool) {
        let until = t + secs as f64;
        match &mut self.watch {
            Some(w) if !full => w.until = until,
            _ => self.watch = Some(Watch { until, next: t, last: Reporter::default() }),
        }
    }
    /// 有会话的全部线路。
    pub(super) fn links(&self) -> Vec<(NodeId, LinkState)> {
        let Some(j) = &self.net else { return vec![] };
        let relay = |circuit: u32| {
            let c = self.core.circuits.get(circuit);
            let name = c.and_then(|c| j.client.map().get(&self.core.t.get(c.relay)?.id)).map(|m| m.name.clone());
            // 控制器兼作中继时不是成员，写出它的地址。
            name.or_else(|| {
                let c = c?;
                let s = self.core.socks.get(&c.sock)?;
                Some(format!("{}://{}", format!("{:?}", s.kind).to_lowercase(), s.remote.unwrap_or(c.to)))
            })
            .unwrap_or_default()
        };
        let all = self.core.t.iter().filter(|(_, x)| j.client.map().get(&x.id).is_some());
        all.filter_map(|(_, x)| Some((x.id, crate::test::state(x.chan.as_deref()?, !x.away && !x.lost, relay)))).collect()
    }

    pub(super) fn on_test(&mut self, t: f64, trial: Trial) {
        let why = match self.core.t.find(&trial.to) {
            _ if !self.prefs.remote_test => "这台设备不允许从控制台测速",
            _ if self.trial.is_some() => "这台设备正在测速",
            None => "这台设备现在不能与对方通信",
            Some(peer) => {
                self.trial = Some(Running { trial, peer, wait: Some(t + REACH), next: t, missed: false });
                return;
            }
        };
        self.tested(trial.id, Err(why.into()));
    }
    fn tested(&mut self, id: String, r: Result<Outcome, String>) {
        if let Some(j) = &mut self.net {
            j.client.tested(id, r);
        }
    }
    /// 停下，不再有结果：控制台不要了，或者与控制器断开了。
    pub(super) fn stop_test(&mut self, id: Option<&str>) {
        let Some(r) = self.trial.take_if(|r| id.is_none_or(|id| r.trial.id == id)) else { return };
        if r.wait.is_none()
            && let Some(c) = self.core.t.get_mut(r.peer).and_then(|x| x.chan.as_mut())
        {
            c.test = None;
            // 对方也不必再发。
            if let Some(b) = (Frame::Test { start: false, dir: 1, secs: 0, kbps: 0 }).encode() {
                c.link.control(None, &b);
            }
        }
    }
    /// 一次测试做完了。是控制台要的就交给它，否则退回去。
    pub(super) fn finish_test(&mut self, peer: PeerId, report: Box<Report>) -> Option<Box<Report>> {
        let Some(r) = self.trial.take_if(|r| r.peer == peer && r.wait.is_none()) else { return Some(report) };
        self.samples(&r.trial.id, &report.samples);
        let mut o = report.outcome();
        // 对方不发的时候，什么也没有收到。
        o.down.take_if(|w| w.rate == 0.0);
        let result = if o.up.is_none() && o.down.is_none() {
            Err("对方没有发来数据：它的测速限额用完了（每十分钟约五分钟），或者正在与别的设备测速".into())
        } else {
            Ok(o)
        };
        self.tested(r.trial.id, result);
        None
    }
    fn samples(&mut self, id: &str, all: &[Sample]) {
        if let Some(j) = &mut self.net {
            all.iter().for_each(|s| j.client.sample(id, s.clone()));
        }
    }

    /// 推进这两件事，返回下次的时刻。
    pub(super) fn live(&mut self, t: f64) -> f64 {
        let mut next = f64::INFINITY;
        self.watch.take_if(|w| t > w.until);
        if let Some(mut w) = self.watch.take() {
            if t >= w.next {
                // 落后很多时不补报。
                w.next = (w.next + 1.0).max(t + 0.5);
                let all = w.last.report((t * 1e3) as u64, self.links());
                if let Some(j) = &mut self.net {
                    j.client.links(all);
                }
            }
            next = w.next;
            self.watch = Some(w);
        }
        next.min(self.run_test(t))
    }
    fn run_test(&mut self, t: f64) -> f64 {
        let Some(mut r) = self.trial.take_if(|r| t >= r.next) else { return self.trial.as_ref().map_or(f64::INFINITY, |r| r.next) };
        r.next = t + PULL;
        let mut samples = vec![];
        let failed = match (self.core.t.get_mut(r.peer), r.wait) {
            (None, _) => Some("对方已经不是成员"),
            (Some(x), Some(until)) => match &mut x.chan {
                Some(c) if x.lost || c.test.as_ref().is_some_and(|x| !x.done) => (t > until).then_some("对方没有回应，或者正在测试它"),
                Some(c) => {
                    c.test = Some(Box::new(Test::new(t, c, r.trial.secs.min(60) as u16, 0, r.trial.up, r.trial.down).sampled()));
                    c.chores = t;
                    r.wait = None;
                    self.core.touch(r.peer);
                    None
                }
                None => {
                    self.core.dial_if_down(t, r.peer);
                    (t > until).then_some("没有连上对方")
                }
            },
            (Some(x), None) => match x.chan.as_mut().and_then(|c| c.test.as_mut()) {
                Some(x) => {
                    samples = std::mem::take(&mut x.report.samples);
                    None
                }
                None => std::mem::replace(&mut r.missed, true).then_some("与对方的连接中断了"),
            },
        };
        self.samples(&r.trial.id, &samples);
        if let Some(why) = failed {
            self.tested(r.trial.id, Err(why.into()));
            return f64::INFINITY;
        }
        let next = r.next;
        self.trial = Some(r);
        next
    }
}
