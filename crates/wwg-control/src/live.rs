//! 即时指标和测速。没有人看控制台、没有人测速时，成员什么都不发。
//!
//! 有人看时，控制器请设备每秒报一次（[`Notice::Watch`]），到期自动停；第一次报全部线路，此后只报有变化的。
//! 测速由一端执行（[`Notice::Test`]），边测边报（[`Request::Sample`]），最后交回结果（[`Request::Tested`]）。
use crate::msg::{Carrier, Notice, clip};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use wwg_crypto::NodeId;

/// 一条消息最多带这么多条线路，不超过 [`crate::MAX_REQUEST`]。
pub const LINKS: usize = 20;
/// 一条线路最多报这么多条承载。
pub const PATHS: usize = 8;
/// 请设备报指标，一次最多这么多秒。
pub const WATCH: u32 = 60;
/// 指标和测速另有限额，不占其他请求的：攒满为 BURST，每秒恢复 RATE 条。
const BURST: f64 = 200.0;
const RATE: f64 = 20.0;

fn no(x: &bool) -> bool {
    !*x
}
fn nil(x: &u64) -> bool {
    *x == 0
}

/// 到一个成员的线路现在怎样。计数都从这次连上算起，变小说明重新连过。
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct LinkState {
    #[serde(skip_serializing_if = "no")]
    pub up: bool,
    /// 内层字节。
    #[serde(rename = "tx", skip_serializing_if = "nil")]
    pub inner_tx: u64,
    #[serde(rename = "rx", skip_serializing_if = "nil")]
    pub inner_rx: u64,
    /// 发到线上的字节，含包头、修复包和重传。
    #[serde(rename = "wire", skip_serializing_if = "nil")]
    pub wire_tx: u64,
    /// 发出的源包、修复包、重传包。
    #[serde(rename = "src", skip_serializing_if = "nil")]
    pub source: u64,
    #[serde(rename = "rep", skip_serializing_if = "nil")]
    pub repair: u64,
    #[serde(skip_serializing_if = "nil")]
    pub rtx: u64,
    /// 收的方向：应收、线上丢、纠错补回、重传补回、最终没到。
    #[serde(rename = "exp", skip_serializing_if = "nil")]
    pub expected: u64,
    #[serde(rename = "miss", skip_serializing_if = "nil")]
    pub missed: u64,
    #[serde(rename = "fix", skip_serializing_if = "nil")]
    pub fixed: u64,
    #[serde(rename = "re", skip_serializing_if = "nil")]
    pub refetched: u64,
    #[serde(skip_serializing_if = "nil")]
    pub gone: u64,
    #[serde(skip_serializing_if = "no")]
    pub fec: bool,
    /// 往返，毫秒：平滑的、最近最小的。
    #[serde(rename = "rtt")]
    pub srtt_ms: f64,
    #[serde(rename = "min")]
    pub min_ms: f64,
    /// 估计的可用速率。
    pub mbps: f64,
    /// 内层包以外的部分也算在内的路径 MTU。
    pub mtu: u16,
    /// 正在使用的承载条数。
    pub count: u32,
    pub cipher: String,
    /// 用得多的在前，最多 [`PATHS`] 条。
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<PathState>,
}
/// 一条承载。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PathState {
    pub kind: Carrier,
    /// 经过的中继的名称，不是成员的写成 `udp://地址:端口`；直连为空。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<String>,
    #[serde(default)]
    pub mtu: u16,
    #[serde(default, skip_serializing_if = "no")]
    pub active: bool,
    #[serde(default, skip_serializing_if = "no")]
    pub dead: bool,
    #[serde(default, rename = "rtt")]
    pub rtt_ms: f64,
    #[serde(default, rename = "min")]
    pub min_ms: f64,
    #[serde(default)]
    pub mbps: f64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Idle,
    /// 执行测速的一端发，对方收。
    Up,
    Down,
}
/// 测速过程中的一个点。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Sample {
    pub phase: Phase,
    /// 从这一阶段开始算起的毫秒数。`t` 已经用来写消息名。
    #[serde(rename = "ms")]
    pub t: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mbps: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<f64>,
    /// 线上丢的、最终没到的，百分比。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loss: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub residual: Option<f64>,
}
/// 往返，毫秒。
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Delay {
    pub min: f64,
    pub mean: f64,
    pub p99: f64,
    pub jitter: f64,
}
/// 一个方向的结果：`rate` 是 Mbps，`delay` 是满载时的往返，其余是百分比。
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Way {
    pub rate: f64,
    pub loss: f64,
    pub after_fec: f64,
    pub residual: f64,
    pub repair: f64,
    pub rtx: f64,
    pub dropped: f64,
    pub delay: Option<Delay>,
}
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Outcome {
    pub kind: Option<Carrier>,
    pub carriers: u32,
    pub relayed: bool,
    pub idle: Option<Delay>,
    pub up: Option<Way>,
    pub down: Option<Way>,
}

/// 要执行的一次测速。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Trial {
    pub id: String,
    pub to: NodeId,
    pub secs: u32,
    #[serde(default)]
    pub up: bool,
    #[serde(default)]
    pub down: bool,
}

/// 控制器记着谁在报、谁在测。
#[derive(Default)]
pub(crate) struct Live {
    watched: HashMap<NodeId, Watched>,
    trials: Vec<(NodeId, Trial, u64)>,
}
struct Watched {
    until: u64,
    /// 收到过全部线路。
    ready: bool,
    links: BTreeMap<NodeId, LinkState>,
    limit: (f64, u64),
}
/// 到期之后再留几秒，等在途的那一次。
const STAY: u64 = 5;

impl Live {
    pub fn watch(&mut self, now: u64, id: &NodeId, secs: u32) -> Notice {
        let secs = secs.min(WATCH);
        let old = self.watched.get_mut(id).filter(|w| w.until >= now);
        let full = old.is_none();
        match old {
            Some(w) => w.until = now + secs as u64,
            None => {
                self.watched.insert(*id, Watched { until: now + secs as u64, ready: false, links: BTreeMap::new(), limit: (0.0, now) });
            }
        }
        Notice::Watch { secs, full }
    }
    /// 要设备发来的才收，而且不能太多。
    pub fn wants(&mut self, now: u64, id: &NodeId) -> bool {
        if self.trials.iter().any(|t| t.0 == *id) {
            return true;
        }
        let Some(w) = self.watched.get_mut(id) else { return false };
        w.limit = ((w.limit.0 - now.saturating_sub(w.limit.1) as f64 * RATE).max(0.0) + 1.0, now);
        w.limit.0 <= BURST
    }
    /// 收下一次报告的一部分；收齐时返回全部线路。
    pub fn links(&mut self, id: &NodeId, r: Links) -> Option<Vec<(NodeId, LinkState)>> {
        let w = self.watched.get_mut(id)?;
        if r.full {
            w.links.clear();
            w.ready = true;
        }
        if !w.ready {
            return None;
        }
        r.gone.iter().for_each(|x| drop(w.links.remove(x)));
        for (to, mut l) in r.links.into_iter().take(LINKS) {
            l.paths.truncate(PATHS);
            l.cipher = clip(&l.cipher);
            l.paths.iter_mut().filter_map(|p| p.relay.as_mut()).for_each(|r| *r = clip(r));
            if w.links.len() < crate::MAX_MEMBERS || w.links.contains_key(&to) {
                w.links.insert(to, l);
            }
        }
        (!r.more).then(|| w.links.iter().map(|(id, l)| (*id, l.clone())).collect())
    }
    pub fn start(&mut self, now: u64, from: NodeId, t: Trial) {
        let until = now + 2 * t.secs as u64 + 60;
        self.trials.push((from, t, until));
    }
    pub fn runs(&self, from: &NodeId, id: &str) -> bool {
        self.trials.iter().any(|t| t.0 == *from && t.1.id == id)
    }
    /// 不再等它的结果，返回由谁执行。
    pub fn finish(&mut self, id: &str) -> Option<NodeId> {
        let i = self.trials.iter().position(|t| t.1.id == id)?;
        Some(self.trials.swap_remove(i).0)
    }
    /// 设备断开了：返回它没有做完的测速。
    pub fn left(&mut self, id: &NodeId) -> Vec<String> {
        self.watched.remove(id);
        self.trials.extract_if(.., |t| t.0 == *id).map(|t| t.1.id).collect()
    }
    /// 去掉到期的，返回下一个到期的时刻。
    pub fn tidy(&mut self, now: u64) -> Option<u64> {
        self.watched.retain(|_, w| w.until + STAY > now && w.until <= now + WATCH as u64);
        self.trials.retain(|t| t.2 > now);
        self.watched.values().map(|w| w.until + STAY).chain(self.trials.iter().map(|t| t.2)).min()
    }
}

/// 一次报告，线路太多时分成几条。
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Links {
    /// 设备自己的单调时钟，毫秒。
    pub ms: u64,
    /// 从头报起：没有列出的都没有会话。
    #[serde(skip_serializing_if = "no")]
    pub full: bool,
    /// 有变化的。
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub links: Vec<(NodeId, LinkState)>,
    /// 会话已经没有了的。
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub gone: Vec<NodeId>,
    /// 后面还有。
    #[serde(skip_serializing_if = "no")]
    pub more: bool,
}

/// 设备一侧：记着上次报了什么，只报有变化的。
#[derive(Default)]
pub struct Reporter(Option<BTreeMap<NodeId, LinkState>>);
impl Reporter {
    /// 整理成要发的几条。now 是现在的全部线路。
    pub fn report(&mut self, ms: u64, now: Vec<(NodeId, LinkState)>) -> Vec<Links> {
        let new: BTreeMap<NodeId, LinkState> = now.into_iter().collect();
        let full = self.0.is_none();
        let old = self.0.take().unwrap_or_default();
        let mut news: Vec<(NodeId, LinkState)> = new.iter().filter(|x| old.get(x.0) != Some(x.1)).map(|x| (*x.0, x.1.clone())).collect();
        let mut gone: Vec<NodeId> = old.keys().filter(|id| !new.contains_key(id)).copied().collect();
        self.0 = Some(new);
        let mut out = vec![];
        loop {
            let (links, left) = (news.split_off(news.len().saturating_sub(LINKS)), gone.split_off(gone.len().saturating_sub(5 * LINKS)));
            let more = !news.is_empty() || !gone.is_empty();
            out.push(Links { ms, full: full && out.is_empty(), links, gone: left, more });
            if !more {
                return out;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MAX_REQUEST, Request, encode};

    fn id(n: u32) -> NodeId {
        let mut x = [0; 32];
        x[..4].copy_from_slice(&n.to_be_bytes());
        NodeId(x)
    }
    fn state(n: u64) -> LinkState {
        LinkState { up: true, inner_tx: n, srtt_ms: 1.25, cipher: "aes".into(), ..Default::default() }
    }

    #[test]
    fn only_changes_are_sent() {
        let (mut r, mut l) = (Reporter::default(), Live::default());
        let me = id(9);
        assert_eq!(l.watch(100, &me, 8), Notice::Watch { secs: 8, full: true });
        let all: Vec<_> = (0..120).map(|i| (id(i), state(i as u64))).collect();
        let mut send = |l: &mut Live, now: &[(NodeId, LinkState)]| {
            let parts = r.report(5, now.to_vec());
            let last = parts.len() - 1;
            let got: Vec<_> = parts.iter().map(|p| l.links(&me, p.clone())).collect();
            assert!(got[..last].iter().all(Option::is_none));
            (parts, got[last].clone())
        };
        let (parts, got) = send(&mut l, &all);
        assert_eq!((parts.len(), parts[0].full, parts[1].full, got), (all.len().div_ceil(LINKS), true, false, Some(all.clone())));
        // 没有变化时只有一条很短的
        let (parts, got) = send(&mut l, &all);
        assert_eq!((parts, got), (vec![Links { ms: 5, ..Default::default() }], Some(all.clone())));
        let mut next = all[1..].to_vec();
        next[3].1.inner_tx += 1;
        let (parts, got) = send(&mut l, &next);
        assert_eq!((parts[0].links.len(), &parts[0].gone[..], got), (1, &[id(0)][..], Some(next.clone())));
        // 续期不重来；过期之后从头报起，没有报全之前不算
        assert_eq!(l.watch(105, &me, 8), Notice::Watch { secs: 8, full: false });
        assert_eq!((l.tidy(117), l.tidy(118)), (Some(118), None));
        assert_eq!(l.links(&me, Links::default()), None);
        assert_eq!(l.watch(120, &me, 8), Notice::Watch { secs: 8, full: true });
        assert_eq!(l.links(&me, Links::default()), None);
    }

    #[test]
    fn messages_fit() {
        let big = u64::MAX / 7;
        let path = PathState {
            kind: Carrier::Tcp,
            relay: Some("中".repeat(64)),
            mtu: 65535,
            active: true,
            dead: true,
            rtt_ms: 12345.67,
            min_ms: 12345.67,
            mbps: 123456.78,
        };
        let l = LinkState {
            up: true,
            fec: true,
            inner_tx: big,
            inner_rx: big,
            wire_tx: big,
            source: big,
            repair: big,
            rtx: big,
            expected: big,
            missed: big,
            fixed: big,
            refetched: big,
            gone: big,
            srtt_ms: 12345.67,
            min_ms: 12345.67,
            mbps: 123456.78,
            mtu: 65535,
            count: 64,
            cipher: "chacha20poly1305".into(),
            paths: vec![path; PATHS],
        };
        let mut r = Reporter::default();
        r.report(big, (100..100 + 5 * LINKS as u32).map(|i| (id(i), LinkState::default())).collect());
        let r = r.report(big, (0..LINKS as u32).map(|i| (id(i), l.clone())).collect());
        let len = encode(&Request::Links(r[0].clone())).len();
        assert!(r.len() == 1 && r[0].gone.len() == 5 * LINKS && len < MAX_REQUEST, "{len}");
        let text = serde_json::to_string(&LinkState { paths: vec![], ..l.clone() }).unwrap();
        assert_eq!(serde_json::from_str::<LinkState>(&text).unwrap(), LinkState { paths: vec![], ..l });
    }

    #[test]
    fn reports_nobody_asked_for() {
        let (mut l, me) = (Live::default(), id(1));
        assert!(!l.wants(0, &me) && l.links(&me, Links { full: true, ..Default::default() }).is_none());
        l.watch(0, &me, 9999);
        assert_eq!(l.tidy(0), Some(WATCH as u64 + STAY));
        assert_eq!((0..999).filter(|_| l.wants(0, &me)).count(), BURST as usize);
        let t = Trial { id: "x".into(), to: id(2), secs: 5, up: true, down: true };
        l.start(0, me, t);
        assert!(l.wants(0, &me) && l.runs(&me, "x") && !l.runs(&id(2), "x") && !l.runs(&me, "y"));
        assert_eq!((l.left(&id(2)).len(), l.left(&me), l.finish("x")), (0, vec!["x".to_string()], None));
    }
}
