//! 控制器和事件循环的连接：把各节点发来的请求交给控制器，执行它要做的动作，存盘。
//! `wwg-ctl` 用它；双端直连时监听端的 `wwg` 也用它，这时本机同时是控制器和成员，两者在同一个进程里来往。
use crate::api::Call;
use crate::client::{framed, send_framed, unix};
use crate::core::{Core, Note};
use crate::files::Dir;
use crate::logs::log;
use crate::table::PeerId;
use serde_json::json;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use wwg_base::{now, unix_ms};
use wwg_control::bundle::Collect;
use wwg_control::flow::Flow;
use wwg_control::{Action, Command, Controller, Info, Member, Site, Via, View};
use wwg_crypto::{Identity, Key, NodeId};

/// 状态写不进磁盘时，隔这么久再试（秒）。
const RETRY: f64 = 30.0;
/// 这么久之内写成过，就当磁盘是好的。
const FRESH: f64 = 60.0;
/// 连着的成员上次从哪个地址来。没有它也能运行，所以单独一个文件，也不和状态一起写。
const SEEN: &str = "seen.json";
/// 启动后分批去找它们，每批几个、隔多久（秒）。
const CALLS: usize = 16;
const GAP: f64 = 0.05;

/// 本进程里的成员与控制器之间的来往。
struct Inner {
    id: NodeId,
    up: bool,
    /// 没有连着时，这个时刻再连。
    again: f64,
    inbox: Vec<Arc<[u8]>>,
}

pub struct Hub {
    pub c: Controller,
    site: Site,
    /// 状态文件的名称。
    file: &'static str,
    doors: Vec<(Via, Key)>,
    /// 等可靠流发完再断开，最迟到这个时刻。
    closing: HashMap<PeerId, f64>,
    wake: f64,
    /// 状态没能存盘的原因，以及何时再试。
    unsaved: Option<(String, f64)>,
    /// 上次存好的时刻。
    stored: f64,
    inner: Option<Inner>,
    /// 用着控制台算出的视图。
    gated: bool,
    /// 各台设备报告的资料，等控制台来取。
    infos: Vec<(NodeId, Info)>,
    /// 流量记录，以及没有记下的条数。
    flows: Vec<(NodeId, Vec<Flow>, u64)>,
    /// 设备报来的即时指标、测速的过程和结果。
    live: Vec<Action>,
    /// 上次问过之后，控制器处理过事情；从盘上重新开始过，要重新交来视图。
    polled: bool,
    reloaded: bool,
    /// 已经报告过在线的成员。
    here: HashSet<NodeId>,
    /// 必须停下来的错误，由 `settle` 报告。
    fatal: Option<io::Error>,
    /// 存着的成员地址，以及何时再核对一遍。
    seen: BTreeMap<NodeId, SocketAddr>,
    look: f64,
    looked: f64,
    /// 刚启动，还要去找的成员，和下一批的时刻。
    calls: Vec<(NodeId, SocketAddr)>,
    call_at: f64,
    born: f64,
}

impl Hub {
    pub fn load(id: Arc<Identity>, dir: &Dir, file: &'static str) -> io::Result<Option<Hub>> {
        let Some(text) = dir.text(file)? else { return Ok(None) };
        let c = Controller::load(id, &text).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        Ok(Some(Hub {
            c,
            site: Site::default(),
            file,
            doors: vec![],
            closing: HashMap::new(),
            wake: 0.0,
            unsaved: None,
            stored: f64::NEG_INFINITY,
            inner: None,
            gated: false,
            infos: vec![],
            flows: vec![],
            live: vec![],
            polled: false,
            reloaded: false,
            here: HashSet::new(),
            fatal: None,
            seen: BTreeMap::new(),
            look: f64::INFINITY,
            looked: f64::NEG_INFINITY,
            calls: vec![],
            call_at: f64::INFINITY,
            born: now(),
        }))
    }
    pub fn start(&mut self, core: &mut Core, dir: &Dir) -> io::Result<()> {
        self.doors(core);
        // 上次意外停下时，成员还不知道会话没有了，没有流量的要等到下次保活才会发现，其间谁也找不到它们。主动去找。
        let old = dir.text(SEEN).ok().flatten().and_then(|s| serde_json::from_str::<BTreeMap<String, SocketAddr>>(&s).ok());
        self.seen = old.unwrap_or_default().into_iter().filter_map(|(id, at)| Some((id.parse().ok()?, at))).collect();
        (self.calls, self.call_at) = (self.seen.iter().map(|x| (*x.0, *x.1)).collect(), now() + 0.02);
        self.actions(core, dir).map(drop)
    }
    fn call(&mut self, t: f64, core: &mut Core) {
        for (id, at) in self.calls.split_off(self.calls.len().saturating_sub(CALLS)) {
            if let (Some(p), Some(kem)) = (core.t.find(&id), self.c.kem(&id).and_then(|k| k.try_into().ok())) {
                core.call_back(t, p, at, Box::new(kem));
            }
        }
        self.call_at = if self.calls.is_empty() { f64::INFINITY } else { t + GAP };
    }
    /// 记下连着的成员现在的地址。
    fn note_seen(&mut self, t: f64, core: &Core, dir: &Dir) {
        (self.look, self.looked) = (f64::INFINITY, t);
        let map = self.c.map();
        let mut new: BTreeMap<NodeId, SocketAddr> = core.t.iter().filter_map(|(p, x)| Some((x.id, core.remote(p)?))).collect();
        if t - self.born < 60.0 {
            // 刚启动，还没有连回来的先留着。
            for (id, at) in &self.seen {
                new.entry(*id).or_insert(*at);
            }
        }
        new.retain(|id, _| map.get(id).is_some());
        if new != self.seen {
            self.seen = new;
            let list: BTreeMap<String, SocketAddr> = self.seen.iter().map(|(id, at)| (id.to_string(), *at)).collect();
            let _ = dir.write(SEEN, &serde_json::to_vec(&list).expect("总能写成 JSON"));
        }
    }

    /// 端口或对外地址变了。
    pub fn set_site(&mut self, site: Site) {
        self.site = site;
        self.c.set_site(unix(), self.site.clone());
        self.wake = 0.0;
    }

    pub fn set_views(&mut self, views: Option<HashMap<NodeId, View>>) {
        self.gated = views.is_some();
        self.c.set_views(unix(), views);
        self.wake = 0.0;
    }
    /// 请一台设备收集诊断资料。超过时间没有交来时，要由控制器按时发现。
    pub fn collect(&mut self, to: &NodeId, c: Collect) -> Result<(), String> {
        self.wake = 0.0;
        self.c.collect(unix(), to, c)
    }
    /// 成员可能有变化。问过就清掉。
    pub fn polled(&mut self) -> bool {
        std::mem::take(&mut self.polled)
    }
    pub fn flows(&mut self) -> Vec<(NodeId, Vec<Flow>, u64)> {
        std::mem::take(&mut self.flows)
    }
    pub fn infos(&mut self) -> Vec<(NodeId, Info)> {
        std::mem::take(&mut self.infos)
    }
    /// 设备报来的 [`Action::Links`]、[`Action::Sample`]、[`Action::Tested`]，先来的在前。
    pub fn live(&mut self) -> Vec<Action> {
        std::mem::take(&mut self.live)
    }
    pub fn reloaded(&mut self) -> bool {
        std::mem::take(&mut self.reloaded)
    }

    /// 每轮等待之前调用，返回最迟何时要再处理。
    pub fn timers(&mut self, t: f64, core: &mut Core, dir: &Dir) -> io::Result<f64> {
        if t >= self.wake {
            let u = unix_ms();
            let next = self.c.poll(u / 1000);
            self.polled = true;
            self.wake = t + next.saturating_mul(1000).saturating_sub(u).clamp(5, 3_600_000) as f64 * 1e-3;
            self.actions(core, dir)?;
        }
        if self.unsaved.as_ref().is_some_and(|u| t >= u.1) {
            self.store(dir);
        }
        if t >= self.call_at {
            self.call(t, core);
        }
        if t >= self.look {
            self.note_seen(t, core, dir);
        }
        let retry = self.unsaved.as_ref().map_or(f64::INFINITY, |u| u.1).min(self.call_at).min(self.look);
        let closing = if self.closing.is_empty() { f64::INFINITY } else { t + 0.05 };
        // 本进程里的成员：有消息等它收就立即处理，断开了就到时候再接上。
        let inner = self.inner.as_ref().map_or(f64::INFINITY, |x| match () {
            _ if !x.inbox.is_empty() => t,
            _ if !x.up => x.again,
            _ => f64::INFINITY,
        });
        Ok(self.wake.min(retry).min(closing).min(inner))
    }
    /// 每轮处理完通知和命令之后调用。
    pub fn settle(&mut self, t: f64, core: &mut Core, dir: &Dir) -> io::Result<()> {
        self.fatal.take().map_or(Ok(()), Err)?;
        self.actions(core, dir)?;
        let done: Vec<PeerId> = self.closing.iter().filter(|(p, at)| t >= **at || core.sent_all(**p)).map(|x| *x.0).collect();
        for p in done {
            self.closing.remove(&p);
            core.close(p);
            self.tidy(core, p);
        }
        Ok(())
    }

    pub fn on_note(&mut self, core: &mut Core, dir: &Dir, e: &Note) {
        self.wake = 0.0;
        // 连上、断开、换了网络之后（成员会报来新的端点），地址都可能变。稍等一下，也免得频繁写盘。
        self.look = self.look.min((now() + 1.0).max(self.looked + 10.0));
        match e {
            Note::Up { peer, h2, key, kem } => {
                let Some(id) = core.t.get(*peer).map(|x| x.id) else { return };
                if self.c.map().get(&id).is_some() {
                    self.closing.remove(peer); // 是成员，正好重新连上
                }
                match self.doors.iter().find(|d| d.1 == *key) {
                    Some(d) => self.c.connected(unix(), id, d.0, *h2, &kem[..]),
                    None => core.close(*peer),
                }
            }
            Note::Down { peer } => {
                if let Some(id) = core.t.get(*peer).map(|x| x.id) {
                    self.c.disconnected(unix(), &id);
                    self.tidy(core, *peer);
                }
            }
            Note::Message { peer, data } => {
                if let Some(id) = core.t.get(*peer).map(|x| x.id) {
                    if self.unsaved.is_none() && self.c.guest(&id) {
                        self.writable(dir);
                    }
                    self.c.input(unix(), &id, &framed(data));
                }
            }
            _ => {}
        }
    }
    /// 不是成员的来客，断开后不再保留它的资料。
    fn tidy(&mut self, core: &mut Core, p: PeerId) {
        if let Some(x) = core.t.get(p)
            && x.chan.is_none()
            && x.guests.is_empty()
            && self.c.map().get(&x.id).is_none()
        {
            core.remove(p);
        }
    }

    /// 执行一条管理命令并答复。不是管理命令时原样还回来。
    pub fn command(&mut self, core: &mut Core, dir: &Dir, call: Call) -> io::Result<Option<Call>> {
        match serde_json::from_value::<Command>(call.req.clone()) {
            Ok(cmd) if self.gated && moot(&cmd) => call.fail("已经启用网页控制台，内网和出口请在网页里设置；在这里批准不起作用"),
            Ok(cmd) if cmd.changes() && !self.writable(dir) => call.fail(self.full("现在不能改动")),
            Ok(cmd) => {
                let r = self.c.command(unix(), cmd);
                self.wake = 0.0;
                // 先存盘再答复：说了“已移出”，就不能因为断电又回来。
                if self.actions(core, dir)? {
                    call.end(serde_json::to_value(r).unwrap_or(json!({ "error": "应答写不成 JSON" })));
                } else {
                    call.fail(self.full("这次改动没有生效"));
                }
            }
            Err(_) if call.req["cmd"] == "relay" => {
                let (r, unsaved) = (&core.relay, self.unsaved.as_ref().map(|u| &u.0));
                call.end(json!({ "circuits": r.count() / 2, "packets": r.packets, "bytes": r.bytes, "dropped": r.dropped, "unsaved": unsaved }));
            }
            Err(_) => return Ok(Some(call)),
        }
        Ok(None)
    }

    /// 把状态写进磁盘。写不进去时不退出，否则中继和已有的成员也跟着断；过一会儿再试，期间不接纳新成员，也不接受管理改动。
    fn store(&mut self, dir: &Dir) -> bool {
        let r = dir.write(self.file, self.c.save().as_bytes());
        self.c.saved(r.is_ok());
        match r {
            Ok(()) => {
                if self.unsaved.take().is_some() {
                    log("状态又可以写进磁盘了");
                    self.wake = 0.0;
                }
                self.stored = now();
                true
            }
            Err(e) => {
                if self.unsaved.is_none() {
                    log(&format!("状态写不进磁盘：{e}。每 {RETRY:.0} 秒再试一次，在此之前不接纳新成员，也不接受管理改动"));
                }
                self.unsaved = Some((e.to_string(), now() + RETRY));
                false
            }
        }
    }
    /// 磁盘现在能不能写。接纳成员和管理改动之前先看一看，免得做了又要退回去。
    fn writable(&mut self, dir: &Dir) -> bool {
        self.unsaved.is_none() && now() < self.stored + FRESH || self.store(dir)
    }
    fn full(&self, what: &str) -> String {
        format!("{what}：状态写不进磁盘（{}）", self.unsaved.as_ref().map_or("", |u| &u.0))
    }
    /// 从盘上的状态重新开始：有必须先落盘的改动没能写进去。还没有告诉过任何人，断开之后各成员会自己连回来。
    fn rollback(&mut self, core: &mut Core, dir: &Dir) -> io::Result<()> {
        let bad = |e: String| io::Error::new(io::ErrorKind::InvalidData, e);
        let text = dir.text(self.file)?.ok_or_else(|| bad(format!("{} 不见了", self.file)))?;
        self.c = Controller::load(core.id.clone(), &text).map_err(bad)?;
        self.c.saved(false);
        self.c.set_site(unix(), self.site.clone());
        if self.gated {
            self.c.set_views(unix(), Some(HashMap::new())); // 重新交来之前谁也不通，不能变成全通
        }
        self.reloaded = true;
        self.closing.clear();
        self.detach();
        for p in core.t.iter().filter(|x| x.1.chan.is_some()).map(|x| x.0).collect::<Vec<_>>() {
            core.close(p);
        }
        (core.version, self.wake) = (u64::MAX, 0.0);
        Ok(())
    }
    /// 返回假表示有必须先落盘的改动没能写进去，已经退回到改动之前。
    fn actions(&mut self, core: &mut Core, dir: &Dir) -> io::Result<bool> {
        let mut kept = true;
        while let Some(a) = self.c.action() {
            match a {
                Action::Save if self.unsaved.is_some() && !self.c.vital() => {} // 到时候再试，写的总是最新的状态
                Action::Save => {
                    let vital = self.c.vital();
                    if !self.store(dir) && vital {
                        self.rollback(core, dir)?;
                        kept = false;
                    }
                }
                Action::Info { id, info } => self.infos.extend(self.gated.then_some((id, info))),
                a @ Action::Waiting { .. } => self.live.extend(self.gated.then_some(a)),
                Action::Flows { id, flows, lost } => self.flows.push((id, flows, lost)),
                a @ (Action::Links { .. }
                | Action::Sample { .. }
                | Action::Tested { .. }
                | Action::Piece { .. }
                | Action::Packed { .. }
                | Action::Proofs { .. }) => self.live.push(a),
                Action::Warn(what) => log(&what),
                Action::Doors => self.doors(core),
                Action::Send { to, data } => match &mut self.inner {
                    Some(x) if x.id == to => x.inbox.push(data),
                    _ => {
                        if let Some(p) = core.t.find(&to) {
                            send_framed(core, p, &data);
                        }
                    }
                },
                Action::Close { id } if self.inner.as_ref().is_some_and(|x| x.id == id) => self.detach(),
                Action::Close { id } => {
                    if let Some(p) = core.t.find(&id) {
                        self.closing.insert(p, now() + 5.0);
                    }
                }
            }
        }
        self.members(core);
        Ok(kept)
    }
    pub fn doors(&mut self, core: &mut Core) {
        self.doors = self.c.doors(unix());
        let (noks, codes): (Vec<_>, Vec<_>) = self.doors.iter().cloned().partition(|d| d.0 == Via::Nok);
        let keys = |v: Vec<(Via, Key)>| v.into_iter().map(|d| d.1).collect::<Vec<_>>();
        // 已移除的成员拿着旧的 NOK 来时也要放行，才能告诉它原因。
        core.t.doors = self.doors.iter().map(|d| d.1.clone()).collect();
        core.set_keys(keys(noks), keys(codes));
    }
    /// 核对公钥要用到成员表里的散列。
    fn members(&mut self, core: &mut Core) {
        let map = self.c.map();
        if core.version == map.version() {
            return;
        }
        core.version = map.version();
        let me = core.id.id();
        let gone: Vec<PeerId> = core.t.iter().filter(|(_, x)| x.kem_hash.is_some() && map.get(&x.id).is_none()).map(|x| x.0).collect();
        for m in map.members().iter().filter(|m| m.id != me) {
            let p = core.t.insert(m.id, &m.name, m.cipher);
            if let Some(x) = core.t.get_mut(p) {
                x.kem_hash = Some(m.kem);
            }
        }
        for p in gone {
            // 先让“已被移出”的通知发出去，但不再收它的数据，也不再替它转发。
            if let Some(x) = core.t.get_mut(p) {
                (x.kem_hash, x.nets) = (None, vec![]);
            }
            core.relay.forget(p, &mut core.t);
            self.closing.entry(p).or_insert(now() + 5.0);
        }
    }

    // ---- 本进程里的成员 ----

    /// 该把本进程里的成员接上来了吗。
    pub fn due(&self, t: f64) -> bool {
        self.inner.as_ref().is_none_or(|x| !x.up && t >= x.again)
    }
    pub fn linked(&self) -> bool {
        self.inner.as_ref().is_some_and(|x| x.up)
    }
    /// 接上本进程里的成员。joined 为假表示它还没有拿到成员表，接下来会提出加入；控制器必须已经登记过它。
    pub fn attach(&mut self, me: &Identity, handshake: [u8; 32], joined: bool) {
        self.inner = Some(Inner { id: me.id(), up: true, again: 0.0, inbox: vec![] });
        let door = if joined { Via::Nok } else { Via::Code(0) };
        self.c.connected(unix(), me.id(), door, handshake, &me.kem_public()[..]);
        self.wake = 0.0;
    }
    fn detach(&mut self) {
        if let Some(x) = &mut self.inner {
            (x.up, x.again) = (false, now() + 1.0);
        }
    }
    /// 它发来的请求。
    pub fn input(&mut self, core: &mut Core, dir: &Dir, data: &[u8]) {
        if let Some(x) = self.inner.as_ref().filter(|x| x.up) {
            let id = x.id;
            self.c.input(unix(), &id, data);
            self.wake = 0.0;
        }
        if let Err(e) = self.actions(core, dir) {
            self.fatal = Some(e);
        }
    }
    /// 发给它的消息，按次序。
    pub fn inbox(&mut self) -> Vec<Arc<[u8]>> {
        self.inner.as_mut().map(|x| std::mem::take(&mut x.inbox)).unwrap_or_default()
    }
    /// 某个成员的记录有变：上线、离线时在日志里说一声。
    pub fn came(&mut self, m: &Member) {
        if m.online && self.here.insert(m.id) {
            log(&format!("{} 已连接，地址 {}", m.name, m.addrs().map(|a| a.to_string()).collect::<Vec<_>>().join("、")));
        } else if !m.online && self.here.remove(&m.id) {
            log(&format!("{} 断开了", m.name));
        }
    }
    pub fn fail(&mut self, e: io::Error) {
        self.fatal = Some(e);
    }
    /// 还有要断开的来客没有断开。
    pub fn busy(&self) -> bool {
        !self.closing.is_empty()
    }
}
/// 启用控制台之后不再起作用的命令：谁能去哪些内网、用哪个出口，以控制台为准。
fn moot(c: &Command) -> bool {
    match c {
        Command::GrantRoutes { .. } => true,
        Command::Grant { grant, .. } => grant.exit || !grant.routes.is_empty(),
        _ => false,
    }
}
