//! 即时指标和测速。没有人看时，这里什么都不做，也不让设备上报。

use super::*;
use crate::link::{Direction, PathStats, TestRequest, TestResult, TestSample};
use crate::util::new_id;
use serde::Deserialize;
use std::collections::{HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::Condvar;
use std::time::Instant;

/// 每次请设备报这么多秒，快到期时续上。人走了以后最多多报这么久。
const LEASE: u32 = 8;
const RENEW: Duration = Duration::from_secs(4);
/// 这么久没有新数据，就当设备不在报了。
const STALE: Duration = Duration::from_secs(4);
const TICK: Duration = Duration::from_secs(1);
/// 看一台设备时，最多请这么多个对端一起报：对端的数据只用来补上发送方向的丢包。
const HELPERS: usize = 64;

#[derive(Default)]
pub(super) struct Live(Mutex<HashMap<NodeId, Device>>);
#[derive(Default)]
struct Device {
    asked: Option<Instant>,
    /// 最近两次上报。
    old: Option<Report>,
    new: Option<Report>,
    /// 与各成员之间最近一次有流量的时刻。
    busy: HashMap<NodeId, Instant>,
}
struct Report {
    at: Instant,
    ms: u64,
    links: HashMap<NodeId, LinkStats>,
}
/// 一条线路在最近两次上报之间的变化。
struct Span<'a> {
    old: &'a LinkStats,
    new: &'a LinkStats,
    secs: f64,
}
impl Span<'_> {
    fn grew(&self, f: fn(&LinkStats) -> u64) -> u64 {
        f(self.new).saturating_sub(f(self.old))
    }
    fn bps(&self, f: fn(&LinkStats) -> u64) -> u64 {
        (self.grew(f) as f64 * 8.0 / self.secs) as u64
    }
    fn share(&self, part: u64, of: fn(&LinkStats) -> u64) -> Option<f64> {
        let all = self.grew(of);
        (all > 0).then(|| round(part as f64 * 100.0 / all as f64))
    }
    fn loss(&self) -> [Option<f64>; 3] {
        let (missed, fixed, gone) = (self.grew(|l| l.missed), self.grew(|l| l.fixed), self.grew(|l| l.gone));
        [missed, missed.saturating_sub(fixed), gone].map(|x| self.share(x, |l| l.expected))
    }
}
fn round(x: f64) -> f64 {
    (x * 1000.0).round() / 1000.0
}

impl Device {
    fn fresh(&self) -> Option<&Report> {
        self.new.as_ref().filter(|r| r.at.elapsed() < STALE)
    }
    fn span(&self, to: &NodeId) -> Option<Span<'_>> {
        let (new, old) = (self.fresh()?, self.old.as_ref()?);
        let (a, b) = (old.links.get(to)?, new.links.get(to)?);
        // 计数变小说明连接重新建立过，这一秒不算。
        let reset = b.inner_tx < a.inner_tx || b.inner_rx < a.inner_rx || b.expected < a.expected;
        (new.ms > old.ms && !reset).then(|| Span { old: a, new: b, secs: (new.ms - old.ms) as f64 / 1000.0 })
    }
}

impl Live {
    pub(super) fn report(&self, id: NodeId, ms: u64, links: Vec<(NodeId, LinkStats)>) {
        let mut m = lock(&self.0);
        // 没有请它报，或早就没人看了：不留。
        let Some(d) = m.get_mut(&id) else { return };
        let now = Instant::now();
        d.old = d.new.take().filter(|r| r.at.elapsed() < STALE);
        if let Some(o) = &d.old {
            for (to, l) in &links {
                if o.links.get(to).is_some_and(|x| l.inner_tx > x.inner_tx || l.inner_rx > x.inner_rx) {
                    d.busy.insert(*to, now);
                }
            }
        }
        d.new = Some(Report { at: now, ms, links: links.into_iter().collect() });
    }
    pub(super) fn forget(&self, id: &NodeId) {
        lock(&self.0).remove(id);
    }
    /// 请这些设备接着报，并清掉没人看的。
    fn ask(&self, ids: impl Iterator<Item = NodeId>, backend: &dyn Backend) {
        let now = Instant::now();
        let mut due = vec![];
        {
            let mut m = lock(&self.0);
            for id in ids {
                let d = m.entry(id).or_default();
                if d.asked.is_none_or(|t| now - t >= RENEW) {
                    d.asked = Some(now);
                    due.push(id);
                }
            }
            m.retain(|_, d| d.asked.is_some_and(|t| now - t < Duration::from_secs(15)));
        }
        if !due.is_empty() {
            backend.watch(&due, LEASE);
        }
    }
}

/// 从 `a` 到 `b` 的线路，字段见 web/API.md。
fn link(m: &HashMap<NodeId, Device>, a: &NodeId, b: &NodeId, detail: bool) -> Value {
    let mut v = json!({
        "peer": b, "up": false, "tx_bps": null, "rx_bps": null, "wire_bps": null, "loss": null, "tx_loss": null, "after_fec": null, "tx_after_fec": null,
        "residual": null, "tx_residual": null, "redundancy": null, "fec": null, "rtt_ms": null, "min_rtt_ms": null, "mtu": null, "kind": null,
        "carriers": null, "relayed": null, "relay": null, "capacity_mbps": null, "cipher": null, "tx_total": null, "rx_total": null,
    });
    let Some(l) = m.get(a).and_then(|d| d.fresh()?.links.get(b)).filter(|l| l.up) else { return v };
    let first: Option<&PathStats> = l.paths.first();
    let set = json!({
        "up": true, "fec": l.fec, "rtt_ms": round(l.srtt_ms), "min_rtt_ms": round(l.min_ms), "mtu": l.mtu, "kind": first.map(|p| &p.kind), "carriers": l.count,
        "relayed": first.map(|p| p.relay.is_some()), "relay": first.and_then(|p| p.relay.as_ref()), "capacity_mbps": round(l.mbps), "cipher": l.cipher,
        "tx_total": l.inner_tx, "rx_total": l.inner_rx,
    });
    let o = v.as_object_mut().expect("是对象");
    let Value::Object(set) = set else { unreachable!() };
    o.extend(set);
    if let Some(s) = m.get(a).and_then(|d| d.span(b)) {
        o.insert("tx_bps".into(), s.bps(|l| l.inner_tx).into());
        o.insert("rx_bps".into(), s.bps(|l| l.inner_rx).into());
        o.insert("wire_bps".into(), s.bps(|l| l.wire_tx).into());
        o.insert("redundancy".into(), json!(s.share(s.grew(|l| l.repair), |l| l.source)));
        for (k, x) in ["loss", "after_fec", "residual"].into_iter().zip(s.loss()) {
            o.insert(k.into(), json!(x));
        }
    }
    if let Some(s) = m.get(b).and_then(|d| d.span(a)) {
        for (k, x) in ["tx_loss", "tx_after_fec", "tx_residual"].into_iter().zip(s.loss()) {
            o.insert(k.into(), json!(x));
        }
    }
    if detail {
        o.insert("paths".into(), json!(l.paths));
    }
    v
}

impl Live {
    pub(super) fn peer(&self, id: &NodeId, peers: &[NodeId], detail: Option<NodeId>) -> Value {
        let m = lock(&self.0);
        peers.iter().map(|p| link(&m, id, p, detail == Some(*p))).collect()
    }
    /// 对端里现在连着的，供补上发送方向的数据。
    fn linked(&self, id: &NodeId) -> Vec<NodeId> {
        let m = lock(&self.0);
        let up = m.get(id).and_then(|d| d.new.as_ref()).map(|r| r.links.iter().filter(|l| l.1.up).map(|l| *l.0).take(HELPERS).collect());
        up.unwrap_or_default()
    }
    fn all(&self, ids: &HashSet<NodeId>, online: &[NodeId], detail: bool) -> Value {
        let m = lock(&self.0);
        // 报满两次才算得出速率。一台都还没有时说不知道，免得先显示一段 0。
        let ready = |id| m.get(id).is_some_and(|d| d.old.is_some() && d.fresh().is_some());
        let known = online.is_empty() || online.iter().any(ready);
        let mut pairs: HashSet<(NodeId, NodeId)> = HashSet::new();
        for a in ids {
            let links = m.get(a).and_then(|d| d.fresh()).into_iter().flat_map(|r| &r.links);
            pairs.extend(links.filter(|l| l.1.up).map(|(b, _)| if a < b { (*a, *b) } else { (*b, *a) }));
        }
        let (mut bps, mut wire, mut expected, mut missed, mut gone, mut relayed) = (0, 0, 0, 0, 0, 0);
        let mut each: HashMap<NodeId, [u64; 2]> = HashMap::new();
        let mut list: Vec<(u64, f64, NodeId, NodeId)> = vec![];
        for (a, b) in &pairs {
            let (x, y) = (m.get(a).and_then(|d| d.span(b)), m.get(b).and_then(|d| d.span(a)));
            // 送达多少以收方为准；收方没有报时用发方的。
            let rate =
                |rx: &Option<Span>, tx: &Option<Span>| rx.as_ref().map(|s| s.bps(|l| l.inner_rx)).or(tx.as_ref().map(|s| s.bps(|l| l.inner_tx))).unwrap_or(0);
            let (to_a, to_b) = (rate(&x, &y), rate(&y, &x));
            bps += to_a + to_b;
            let mut worst: f64 = 0.0;
            for s in [&x, &y].into_iter().flatten() {
                wire += s.bps(|l| l.wire_tx);
                expected += s.grew(|l| l.expected);
                missed += s.grew(|l| l.missed);
                gone += s.grew(|l| l.gone);
                worst = worst.max(s.loss()[0].unwrap_or(0.0));
            }
            for (id, tx, rx) in [(a, to_b, to_a), (b, to_a, to_b)] {
                let e = each.entry(*id).or_default();
                *e = [e[0] + tx, e[1] + rx];
            }
            let of = |a: &NodeId, b: &NodeId| m.get(a).and_then(|d| d.fresh()?.links.get(b)).and_then(|l| l.paths.first());
            relayed += of(a, b).or(of(b, a)).is_some_and(|p| p.relay.is_some()) as u32;
            let recent = |a: &NodeId, b: &NodeId| m.get(a).and_then(|d| d.busy.get(b)).is_some_and(|t| t.elapsed() < Duration::from_secs(10));
            let worst = if recent(a, b) || recent(b, a) { worst } else { 0.0 };
            // 以发得多、而且自己有数据的一端为准。
            let (from, to) = if (to_a > to_b && y.is_some()) || x.is_none() { (b, a) } else { (a, b) };
            list.push((to_a + to_b, worst, *from, *to));
        }
        let share = |n: u64| (expected > 0).then(|| round(n as f64 * 100.0 / expected as f64));
        let show = |l: &[(u64, f64, NodeId, NodeId)]| -> Vec<Value> {
            l.iter()
                .take(8)
                .map(|(_, _, a, b)| {
                    let mut v = link(&m, a, b, false);
                    v["from"] = json!(a);
                    v
                })
                .collect()
        };
        list.sort_by_key(|l| std::cmp::Reverse(l.0));
        let busy = show(&list[..list.iter().take_while(|l| l.0 > 0).count()]);
        list.sort_by(|a, b| b.1.total_cmp(&a.1));
        let lossy = show(&list[..list.iter().take_while(|l| l.1 > 0.2).count()]);
        let mut v = json!({
            "t": Time::now().0, "bps": known.then_some(bps), "wire_bps": known.then_some(wire), "loss": share(missed), "residual": share(gone),
            "links_up": known.then_some(pairs.len()), "links_relayed": known.then_some(relayed), "busiest": busy, "lossy": lossy,
        });
        if detail {
            let own = each.into_iter().filter(|e| ids.contains(&e.0));
            v["peers"] = own.map(|(id, r)| (id.to_string(), json!(r))).collect::<serde_json::Map<_, _>>().into();
        }
        v
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Status {
    Running,
    Done,
    Failed,
    Canceled,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct SpeedTest {
    id: String,
    from: NodeId,
    to: NodeId,
    direction: Direction,
    seconds: u32,
    status: Status,
    error: Option<String>,
    started_at: Time,
    finished_at: Option<Time>,
    started_by: String,
    #[serde(flatten)]
    result: TestResult,
}
/// 结果保留这么多条。
const KEEP: usize = 200;

/// 每条结果一个文件，第一行是概要，第二行是过程。内存里只留概要。
pub(super) struct Tests {
    dir: PathBuf,
    now: Mutex<Runs>,
    news: Condvar,
}
#[derive(Default)]
struct Runs {
    /// 新的在前。
    done: VecDeque<SpeedTest>,
    running: HashMap<String, (SpeedTest, Vec<TestSample>)>,
}
impl Tests {
    pub(super) fn open(dir: &Path) -> io::Result<Tests> {
        use io::BufRead;
        let dir = dir.join("speedtests");
        std::fs::create_dir_all(&dir)?;
        let mut done = vec![];
        for f in std::fs::read_dir(&dir)? {
            let mut line = String::new();
            let ok = io::BufReader::new(std::fs::File::open(f?.path())?).read_line(&mut line).is_ok();
            if let Some(t) = ok.then(|| serde_json::from_str::<SpeedTest>(&line).ok()).flatten() {
                done.push(t);
            }
        }
        done.sort_by_key(|t| std::cmp::Reverse(t.started_at));
        Ok(Tests { dir, now: Mutex::new(Runs { done: done.into(), ..Default::default() }), news: Condvar::new() })
    }
    fn file(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.json"))
    }
    fn sample(&self, id: &str, s: TestSample) {
        if let Some(r) = lock(&self.now).running.get_mut(id)
            && r.1.len() < 2000
        {
            r.1.push(s);
            self.news.notify_all();
        }
    }
    fn finish(&self, id: &str, status: Status, r: std::result::Result<TestResult, String>) -> Option<SpeedTest> {
        let mut now = lock(&self.now);
        let (mut t, samples) = now.running.remove(id)?;
        (t.status, t.finished_at) = (status, Some(Time::now()));
        match r {
            Ok(r) => t.result = r,
            Err(e) => t.error = Some(e),
        }
        let text = [serde_json::to_vec(&t), serde_json::to_vec(&samples)].map(|x| x.expect("总能写成 JSON")).join(&b'\n');
        if let Err(e) = crate::store::write(&self.dir, &format!("{id}.json"), &text) {
            eprintln!("测速结果没有保存：{e}");
        }
        now.done.push_front(t.clone());
        let keep = KEEP.min(now.done.len());
        for old in now.done.split_off(keep) {
            let _ = std::fs::remove_file(self.file(&old.id));
        }
        self.news.notify_all();
        Some(t)
    }
    /// 设备一直没有交回结果的，不能永远算作进行中。
    fn expire(&self) {
        let late = |t: &SpeedTest| t.started_at.plus_secs(t.seconds as i64 * 2 + 30) < Time::now();
        let over: Vec<String> = lock(&self.now).running.values().filter(|r| late(&r.0)).map(|r| r.0.id.clone()).collect();
        for id in over {
            self.finish(&id, Status::Failed, Err("设备没有在预定时间内交回结果。".into()));
        }
    }
    pub(super) fn get(&self, id: &str) -> Option<(SpeedTest, Vec<TestSample>)> {
        let now = lock(&self.now);
        if let Some(r) = now.running.get(id) {
            return Some(r.clone());
        }
        let t = now.done.iter().find(|t| t.id == id)?.clone();
        let text = std::fs::read_to_string(self.file(id)).unwrap_or_default();
        Some((t, text.split_once('\n').and_then(|x| serde_json::from_str(x.1).ok()).unwrap_or_default()))
    }
}
fn whole(t: &SpeedTest, samples: &[TestSample]) -> Value {
    let mut v = json!(t);
    v["samples"] = json!(samples);
    v
}

impl Api {
    pub fn test_sample(&self, id: &str, s: TestSample) {
        self.tests.sample(id, s);
    }
    pub fn test_end(&self, id: &str, r: std::result::Result<TestResult, String>) {
        let status = if r.is_ok() { Status::Done } else { Status::Failed };
        self.tests.finish(id, status, r);
    }
    /// 推送期间会话是否仍然有效。
    fn valid(&self, session: &Option<String>, uid: &str) -> bool {
        self.store.get().is_some_and(|s| {
            let user = s.users.get(uid).is_some_and(|u| !u.blocked);
            user && session.as_ref().is_none_or(|h| s.sessions.get(h).is_some_and(|x| x.expires > Time::now()))
        })
    }
}

impl Ctx<'_> {
    pub(super) fn live(&self, method: &str, path: &[&str]) -> Result<Option<Response>> {
        match (method, path) {
            ("GET", ["wwg", "live"]) => {
                let detail = self.req.arg("peers") == Some("1");
                let (api, uid, session, limited) = (self.api.clone(), self.uid.clone(), self.session.clone(), self.role.restricted());
                self.see_live()?;
                Ok(Some(ticks(self, move || {
                    let st = api.store.get()?;
                    let own: HashSet<NodeId> = st.peers.iter().filter(|p| !limited || p.1.user == uid).map(|p| *p.0).collect();
                    let away = lock(&api.away).clone();
                    let online: Vec<NodeId> = own.iter().copied().filter(|p| !away.contains_key(p)).collect();
                    api.live.ask(online.iter().copied(), &*api.backend);
                    api.valid(&session, &uid).then(|| api.live.all(&own, &online, detail))
                })))
            }
            ("GET", ["wwg", "live", "peers", id]) => {
                let id = peer_id(id)?;
                self.see_live()?;
                self.mine_only(&id)?;
                peer_exists(&self.st, &id).map_err(|_| Fail::missing("这台设备"))?;
                let detail = self.req.arg("detail").map(peer_id).transpose()?;
                let (api, uid, session) = (self.api.clone(), self.uid.clone(), self.session.clone());
                Ok(Some(ticks(self, move || {
                    let st = api.store.get()?;
                    let offline = lock(&api.away).contains_key(&id);
                    let links = if offline {
                        Value::Null
                    } else {
                        api.live.ask([id].into_iter().chain(api.live.linked(&id)), &*api.backend);
                        api.live.peer(&id, &api.plan(&st).accessible(&id), detail)
                    };
                    api.valid(&session, &uid).then(|| json!({"t": Time::now().0, "links": links}))
                })))
            }
            (_, ["wwg", "speedtests", rest @ ..]) => {
                self.api.tests.expire();
                self.speedtests(method, rest)
            }
            _ => Ok(None),
        }
    }
    fn see_live(&self) -> Result<()> {
        if self.role.restricted() { Ok(()) } else { self.need("peers", Op::Read) }
    }
    fn mine_only(&self, id: &NodeId) -> Result<()> {
        if self.role.restricted() && !self.owns(id) { Err(Fail::denied("你只能查看自己的设备。")) } else { Ok(()) }
    }

    fn speedtests(&self, method: &str, rest: &[&str]) -> Result<Option<Response>> {
        let tests = &self.api.tests;
        let op = match (method, rest) {
            ("GET", _) => Op::Read,
            ("POST", _) => Op::Create,
            _ => Op::Delete,
        };
        let limited = self.role.restricted();
        if !limited {
            self.need("speedtests", op)?;
        }
        let missing = || Fail::missing("这次测速");
        let find = |id: &str| tests.get(id).filter(|t| !limited || self.owns(&t.0.from) || self.owns(&t.0.to)).ok_or_else(missing);
        match (method, rest) {
            ("GET", []) => {
                let peer = self.req.arg("peer").map(peer_id).transpose()?;
                let now = lock(&tests.now);
                let mut all: Vec<&SpeedTest> = now.running.values().map(|r| &r.0).collect();
                all.sort_by_key(|t| std::cmp::Reverse(t.started_at));
                all.extend(&now.done);
                all.retain(|t| peer.is_none_or(|p| t.from == p || t.to == p) && (!limited || self.owns(&t.from) || self.owns(&t.to)));
                all.truncate(KEEP);
                ok(&all)
            }
            ("POST", []) => {
                #[derive(Deserialize)]
                struct New {
                    from: NodeId,
                    to: NodeId,
                    direction: Direction,
                    seconds: u32,
                }
                let n: New = self.body()?;
                self.mine_only(&n.from)?;
                if n.from == n.to || !(3..=30).contains(&n.seconds) {
                    return Err(Fail::invalid("请选两台不同的设备，时间在 3 到 30 秒之间。"));
                }
                peer_exists(&self.st, &n.from)?;
                peer_exists(&self.st, &n.to)?;
                if !self.api.plan(&self.st).accessible(&n.from).contains(&n.to) {
                    return Err(Fail::invalid("策略不允许这两台设备相连，不能测速。"));
                }
                {
                    let away = lock(&self.api.away);
                    if away.contains_key(&n.from) || away.contains_key(&n.to) {
                        return Err(Fail::precondition("有一台设备不在线。"));
                    }
                }
                let t = SpeedTest {
                    id: new_id(),
                    from: n.from,
                    to: n.to,
                    direction: n.direction,
                    seconds: n.seconds,
                    status: Status::Running,
                    error: None,
                    started_at: Time::now(),
                    finished_at: None,
                    started_by: self.uid.clone(),
                    result: TestResult::default(),
                };
                {
                    let mut now = lock(&tests.now);
                    if now.running.values().any(|r| [r.0.from, r.0.to].iter().any(|x| *x == n.from || *x == n.to)) {
                        return Err(Fail::conflict("其中一台设备正在测速，请等它结束。"));
                    }
                    now.running.insert(t.id.clone(), (t.clone(), vec![]));
                }
                let r = TestRequest { id: t.id.clone(), from: t.from, to: t.to, direction: t.direction, seconds: t.seconds };
                if let Err(e) = self.api.backend.test_start(&r) {
                    tests.finish(&t.id, Status::Failed, Err(e));
                    let (t, s) = find(&t.id)?;
                    return Ok(Some(Response::json(201, &whole(&t, &s))));
                }
                let mut log = Log::default();
                log.add("wwg.speedtest.start", &t.id, &[("from", &t.from.to_string()), ("to", &t.to.to_string())]);
                self.api.store.log(&self.who, log);
                Ok(Some(Response::json(201, &whole(&t, &[]))))
            }
            ("GET", [id]) => {
                let (t, s) = find(id)?;
                ok(&whole(&t, &s))
            }
            ("POST", [id, "cancel"]) => {
                let (t, s) = find(id)?;
                if t.status != Status::Running {
                    return ok(&whole(&t, &s));
                }
                self.api.backend.test_stop(id);
                tests.finish(id, Status::Canceled, Ok(TestResult::default()));
                let (t, s) = find(id)?;
                ok(&whole(&t, &s))
            }
            ("DELETE", [id]) => {
                if find(id)?.0.status == Status::Running {
                    return Err(Fail::conflict("测速还在进行，请先停止。"));
                }
                lock(&tests.now).done.retain(|t| t.id != *id);
                let _ = std::fs::remove_file(tests.file(id));
                gone()
            }
            ("GET", [id, "live"]) => {
                find(id)?;
                let (api, id) = (self.api.clone(), id.to_string());
                Ok(Some(Response::events(move |p| {
                    let mut sent = 0;
                    loop {
                        // 先取出来再发：写网络时不能占着锁。
                        let (more, over) = {
                            let now = lock(&api.tests.now);
                            let quiet = |n: &mut Runs| n.running.get(&id).is_some_and(|r| r.1.len() <= sent);
                            let (now, _) = api.tests.news.wait_timeout_while(now, Duration::from_secs(5), quiet).unwrap_or_else(PoisonError::into_inner);
                            now.running.get(&id).map_or((vec![], true), |r| (r.1[sent..].to_vec(), false))
                        };
                        for s in &more {
                            p.send("sample", s)?;
                        }
                        sent += more.len();
                        if over {
                            let Some((t, s)) = api.tests.get(&id) else { return Ok(()) };
                            for s in s.iter().skip(sent).filter(|_| sent > 0) {
                                p.send("sample", s)?;
                            }
                            return p.send("end", &whole(&t, &s));
                        }
                        if more.is_empty() {
                            p.ping()?;
                            api.tests.expire();
                        }
                    }
                })))
            }
            _ => Ok(None),
        }
    }
}

/// 每秒推一次，直到对方走了或会话失效。
fn ticks(_: &Ctx, mut f: impl FnMut() -> Option<Value> + Send + 'static) -> Response {
    Response::events(move |p| {
        let mut next = Instant::now();
        while let Some(v) = f() {
            p.send("tick", &v)?;
            next = (next + TICK).max(Instant::now());
            std::thread::sleep(next - Instant::now().min(next));
        }
        Ok(())
    })
}
