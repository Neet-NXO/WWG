//! 收集诊断资料：控制台请本机收集的，或者本机的管理员运行 `wwg debug`。没有在收集时，这里没有要做的事。
use super::*;
use crate::{diag, logs};
use wwg_control::bundle::{Collect, Hide, MINUTES, PIECE, Piece};

/// 记录期间，隔这么久看一次各条线路。
const LOOK: f64 = 5.0;
/// 一次最多记下这么多条线路，免得成员很多时太大。
const MOST: usize = 100;
/// 控制台太久没有来要下一段，就不留着了。
const HOLD: f64 = 120.0;
/// 日志最多取这么多行。
const LINES: u32 = 20_000;

pub(super) struct Job {
    who: Asker,
    lines: u32,
    hide: Hide,
    links: Vec<Value>,
    trace: Option<String>,
    step: Step,
    /// 下次做事的时刻。
    next: f64,
}
enum Asker {
    /// 控制台，和它给的编号。
    Console(String),
    Local(Call),
}
enum Step {
    /// 记录到这个时刻。
    Record(f64),
    Pack(Receiver<Result<Vec<u8>, String>>),
    /// 等控制台一段段来取。
    Hold(Vec<u8>),
}

impl Node {
    pub(super) fn on_collect(&mut self, t: f64, c: Collect) {
        if !self.prefs.remote_jobs {
            return self.give(Piece { id: c.id, error: Some("这台设备不允许远程任务".into()), ..Default::default() });
        }
        if self.job.is_some() {
            return self.give(Piece { id: c.id, error: Some("这台设备正在收集诊断资料".into()), ..Default::default() });
        }
        log("控制台要求收集诊断资料");
        self.begin(t, Asker::Console(c.id), c.minutes, c.lines, c.hide);
    }
    /// 本机的命令。
    pub(super) fn debug(&mut self, t: f64, c: Call) {
        if self.job.is_some() {
            return c.fail("正在收集诊断资料，请等它完成");
        }
        let hide = serde_json::from_value(c.req["hide"].clone()).unwrap_or_default();
        let minutes = c.req["minutes"].as_u64().unwrap_or(0) as u32;
        self.begin(t, Asker::Local(c), minutes, LINES, hide);
    }
    fn begin(&mut self, t: f64, who: Asker, minutes: u32, lines: u32, hide: Hide) {
        let minutes = minutes.min(MINUTES);
        if minutes > 0 {
            logs::record(true);
        }
        let trace = (minutes > 0).then(String::new);
        self.job = Some(Job { who, lines: lines.min(LINES), hide, links: vec![], trace, step: Step::Record(t + 60.0 * minutes as f64), next: t });
    }
    fn give(&mut self, p: Piece) {
        if let Some(j) = &mut self.net {
            j.client.piece(p);
        }
    }
    /// 控制台不要了，或者与控制器断开了。
    pub(super) fn enough(&mut self, id: Option<&str>) {
        let gone = self.job.take_if(|j| matches!(&j.who, Asker::Console(x) if id.is_none_or(|id| id == x)));
        if gone.is_some_and(|j| matches!(j.step, Step::Record(_))) {
            logs::record(false);
        }
    }
    pub(super) fn on_more(&mut self, t: f64, id: &str, at: u64) {
        let Some(Job { who: Asker::Console(x), step: Step::Hold(all), next, .. }) = &mut self.job else { return };
        let Some(left) = all.get(at as usize..).filter(|l| x == id && !l.is_empty()) else { return };
        *next = t + HOLD;
        let last = left.len() <= PIECE;
        let p = Piece { id: id.into(), at, data: left[..left.len().min(PIECE)].to_vec(), last, error: None };
        if last {
            self.job = None;
        }
        self.give(p);
    }

    /// 推进，返回下次的时刻。
    pub(super) fn gather(&mut self, t: f64) -> f64 {
        let Some(mut j) = self.job.take() else { return f64::INFINITY };
        match &mut j.step {
            Step::Record(until) => {
                if t < j.next {
                    let next = j.next;
                    self.job = Some(j);
                    return next;
                }
                j.links.push(self.lines_now());
                if t < *until {
                    j.next = (t + LOOK).min(*until);
                    let left = (*until - t).ceil();
                    // 等的人走了就不必再记。
                    if matches!(&j.who, Asker::Local(c) if !c.line(json!({ "left": left }))) {
                        logs::record(false);
                        return f64::INFINITY;
                    }
                    let next = j.next;
                    self.job = Some(j);
                    return next;
                }
                if let Some(x) = &mut j.trace {
                    *x = logs::record(false);
                }
                let facts = self.facts(std::mem::take(&mut j.links), j.trace.take());
                let ((tx, rx), waker, lines, hide) = (channel(), self.core.net.waker(), j.lines, j.hide);
                let run = move || {
                    let _ = tx.send(diag::pack(facts, lines, hide));
                    waker.wake();
                };
                if let Err(e) = std::thread::Builder::new().name("diag".into()).spawn(run) {
                    self.packed(t, j, Err(format!("不能开始收集：{e}")));
                    return f64::INFINITY;
                }
                j.step = Step::Pack(rx);
            }
            Step::Pack(rx) => match rx.try_recv() {
                Ok(r) => {
                    self.packed(t, j, r);
                    return self.job.as_ref().map_or(f64::INFINITY, |j| j.next);
                }
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => {
                    self.packed(t, j, Err("收集时出错了".into()));
                    return f64::INFINITY;
                }
            },
            Step::Hold(_) => {
                let next = j.next;
                self.job = (t < next).then_some(j);
                return if self.job.is_some() { next } else { f64::INFINITY };
            }
        }
        self.job = Some(j);
        f64::INFINITY // 打好以后会叫醒
    }
    fn packed(&mut self, t: f64, j: Job, r: Result<Vec<u8>, String>) {
        match (j.who, r) {
            (Asker::Local(c), Err(e)) => c.fail(e),
            (Asker::Local(c), Ok(all)) => {
                all.chunks(PIECE).for_each(|d| {
                    c.line(json!(Piece { data: d.to_vec(), ..Default::default() }));
                });
                c.end(json!({}));
            }
            (Asker::Console(id), Err(e)) => self.give(Piece { id, error: Some(e), ..Default::default() }),
            (Asker::Console(id), Ok(all)) => {
                self.job = Some(Job { who: Asker::Console(id.clone()), step: Step::Hold(all), ..j });
                self.on_more(t, &id, 0);
            }
        }
    }
    /// 各条线路现在的计数。
    fn lines_now(&self) -> Value {
        let map = self.net.as_ref().map(|j| j.client.map());
        let name = |id: &NodeId| map.and_then(|m| m.get(id)).map(|m| m.name.clone());
        let links: Vec<Value> = self
            .links()
            .into_iter()
            .take(MOST)
            .map(|(id, l)| {
                let mut v = json!(l);
                v["name"] = json!(name(&id));
                v
            })
            .collect();
        json!({ "at": logs::stamp(), "links": links })
    }
    fn facts(&self, links: Vec<Value>, trace: Option<String>) -> diag::Facts {
        let mut parts = vec![("status.json", self.status()), ("prefs.json", json!(self.prefs))];
        let client = self.net.as_ref().map(|j| &j.client);
        if let Some(c) = client.filter(|_| self.filter.is_some()) {
            parts.push(("view.json", json!(c.view())));
        }
        diag::Facts {
            parts,
            links,
            trace,
            domain: client.map_or(String::new(), |c| c.view().dns.domain.clone()),
            names: client.into_iter().flat_map(|c| c.map().members()).map(|m| m.name.clone()).chain([self.prefs.name.clone()]).collect(),
        }
    }
}
