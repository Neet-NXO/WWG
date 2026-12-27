//! 模拟的网络：真正的控制器和成员端在内存里直接对接，只有线路指标和测速是编出来的。
//! 接口测试和 `examples/dev.rs` 共用。
#![allow(dead_code)]

pub mod geo;

use std::collections::HashMap;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant};
use wwg_api::*;
use wwg_base::Rng;
use wwg_control::bundle::{Collect, Piece};
use wwg_control::flow::Flow;
use wwg_control::{Action, Carrier, Client, Command, Controller, JoinCode, Local, Nat, Offer, Reach, Reply, Settings, Via, View};
use wwg_crypto::{Cipher, Identity, Key, NodeId};

struct Dev {
    me: Arc<Identity>,
    c: Client,
    up: bool,
    /// 被控制器断开了，成员会自己重连。
    cut: bool,
    /// 控制台要求收集的诊断资料。
    pub asked: Vec<Collect>,
}
struct World {
    root: Arc<Identity>,
    ctl: Controller,
    saved: String,
    doors: Vec<(Via, Key)>,
    devs: Vec<Dev>,
    /// 设为真后，控制器的命令一律失败。
    broken: bool,
    flows: Vec<(NodeId, Vec<Flow>, u64)>,
    /// 诊断资料，交给管理接口。
    /// 原样交给控制台的。
    told: Vec<Event>,
}
pub struct Sim {
    world: Mutex<World>,
    api: Mutex<Weak<Api>>,
    /// 各设备要报指标到什么时候。
    watch: Mutex<HashMap<NodeId, Instant>>,
    woken: Condvar,
    /// 收到过的刷新次数。
    pub refreshed: Mutex<usize>,
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl World {
    fn pump(&mut self) {
        loop {
            let mut idle = true;
            while let Some(a) = self.ctl.action() {
                idle = false;
                match a {
                    Action::Save => {
                        self.saved = self.ctl.save();
                        self.ctl.saved(true);
                    }
                    Action::Doors => self.doors = self.ctl.doors(now()),
                    // 设备资料、指标和测速另由调用者编造
                    Action::Warn(_) | Action::Info { .. } | Action::Links { .. } | Action::Sample { .. } | Action::Tested { .. } | Action::Proofs { .. } => {}
                    Action::Flows { id, flows, lost } => self.flows.push((id, flows, lost)),
                    Action::Waiting { id, name } => self.told.push(Event::Waiting { id, name }),
                    Action::Piece { id, at, data } => self.told.push(Event::Piece { job: id, at, data }),
                    Action::Packed { id, result } => self.told.push(Event::Packed { job: id, result }),
                    Action::Close { id } => {
                        if let Some(d) = self.devs.iter_mut().find(|d| d.me.id() == id) {
                            (d.up, d.cut) = (false, true);
                            d.c.disconnected();
                        }
                    }
                    Action::Send { to, data } => {
                        if let Some(d) = self.devs.iter_mut().find(|d| d.me.id() == to && d.up) {
                            d.c.input(now(), &data);
                        }
                    }
                }
            }
            for d in &mut self.devs {
                while let Some(e) = d.c.event() {
                    idle = false;
                    match e {
                        wwg_control::Event::Send(data) if d.up => self.ctl.input(now(), &d.me.id(), &data),
                        wwg_control::Event::Collect(c) => d.asked.push(c),
                        _ => {}
                    }
                }
            }
            if idle {
                break;
            }
        }
    }
    fn members(&mut self) -> HashMap<NodeId, (bool, u32)> {
        match self.ctl.command(now(), Command::Members) {
            Reply::Members { members } => members.iter().map(|m| (m.member.id, (m.member.online, m.code))).collect(),
            r => panic!("{r:?}"),
        }
    }
    fn dial(&mut self, i: usize) -> bool {
        let keys = self.devs[i].c.control_keys(now());
        let hit = keys.iter().find_map(|(k, by_code)| self.doors.iter().find(|d| d.1 == *k).map(|d| (d.0, *by_code)));
        let Some((via, by_code)) = hit else { return false };
        let mut hs = [0; 32];
        wwg_base::random(&mut hs);
        let me = self.devs[i].me.clone();
        self.devs[i].up = true;
        self.ctl.connected(now(), me.id(), via, hs, me.kem_public());
        self.devs[i].c.connected(&hs, by_code, &me);
        self.pump();
        true
    }
}

impl Sim {
    pub fn new() -> Arc<Sim> {
        let root = Arc::new(Identity::generate());
        let settings = Settings { addrs: vec!["udp://192.0.2.1:4433".parse().unwrap()], ..Default::default() };
        let ctl = Controller::new(root.clone(), now(), settings).unwrap();
        let mut world = World { root, ctl, saved: String::new(), doors: vec![], devs: vec![], broken: false, flows: vec![], told: vec![] };
        world.pump();
        Arc::new(Sim { world: Mutex::new(world), api: Mutex::default(), watch: Mutex::default(), woken: Condvar::new(), refreshed: Mutex::default() })
    }
    pub fn attach(&self, api: &Arc<Api>) {
        *lock(&self.api) = Arc::downgrade(api);
    }
    /// 控制台没开着：此后的变化没有人听。
    pub fn detach(&self) {
        *lock(&self.api) = Weak::new();
    }
    fn api(&self) -> Option<Arc<Api>> {
        lock(&self.api).upgrade()
    }
    /// 做一件事，再把成员的变化告诉管理接口，与真的控制器一样。
    fn act<T>(&self, f: impl FnOnce(&mut World) -> T) -> T {
        let (out, events) = {
            let mut w = lock(&self.world);
            let old = w.members();
            let out = f(&mut w);
            w.pump();
            for i in 0..w.devs.len() {
                if std::mem::take(&mut w.devs[i].cut) && w.devs[i].c.joined() {
                    w.dial(i);
                }
            }
            let new = w.members();
            let mut events = vec![];
            for (id, (online, code)) in &new {
                if !old.contains_key(id) {
                    events.push(Event::Joined { id: *id, code: *code });
                }
                let was = old.get(id).is_some_and(|o| o.0);
                if was != *online {
                    events.push(if *online { Event::Online { id: *id, from: Some([198, 51, 100, id.0[0]].into()) } } else { Event::Offline { id: *id } });
                }
            }
            events.extend(old.keys().filter(|id| !new.contains_key(*id)).map(|id| Event::Left { id: *id }));
            events.extend(std::mem::take(&mut w.flows).into_iter().map(|(id, flows, lost)| Event::Flows { id, flows, lost }));
            events.append(&mut w.told);
            (out, events)
        };
        if let Some(api) = self.api() {
            events.into_iter().for_each(|e| api.event(e));
        }
        out
    }
    /// 一台新设备用加入码连上来。加入码不能用时返回空。
    pub fn join(&self, code: &str, name: &str, platform: &str) -> Option<NodeId> {
        let code: JoinCode = code.parse().ok()?;
        let me = Arc::new(Identity::generate());
        let id = me.id();
        let reach = Reach { at: vec!["udp://198.51.100.7:1000".parse().unwrap()], nat: Nat::Cone, step: 0, carriers: vec![Carrier::Udp] };
        let local = Local {
            name: name.into(),
            platform: platform.into(),
            cipher: Cipher::Aes,
            offer: Offer::default(),
            reach,
            bridge: vec![],
            info: Default::default(),
        };
        self.act(|w| {
            w.devs.push(Dev { c: Client::new(id, code, local), me, up: false, cut: false, asked: vec![] });
            let i = w.devs.len() - 1;
            // 连得上不等于收下：用过的加入码，门可能还没有关。
            w.dial(i)
                && (w.members().contains_key(&id)
                    || matches!(w.ctl.command(now(), Command::Pending), Reply::Pending { devices, .. } if devices.iter().any(|n| n.id == id)))
        })
        .then_some(id)
    }
    /// 这台设备上报流量记录。
    pub fn flows(&self, id: &NodeId, all: &[Flow]) {
        self.act(|w| w.devs.iter_mut().find(|d| d.me.id() == *id).expect("有这台设备").c.flows(all, 0));
    }
    /// 允许或不允许远程任务。
    pub fn allow_jobs(&self, id: &NodeId, on: bool) {
        self.act(|w| {
            // 设备只向启用了控制台的控制器报告资料。
            let views = w.members().into_keys().map(|id| (id, View::open())).collect();
            w.ctl.set_views(now(), Some(views));
            w.ctl.poll(now() + 10); // 不等它攒够改动再发
            w.pump();
            let c = &mut w.devs.iter_mut().find(|d| d.me.id() == *id).expect("有这台设备").c;
            let mut local = c.local().clone();
            local.info.jobs = on;
            c.set_local(local);
        });
    }
    /// 取走控制台对这台设备的要求。
    pub fn asked(&self, id: &NodeId) -> Vec<Collect> {
        std::mem::take(&mut lock(&self.world).devs.iter_mut().find(|d| d.me.id() == *id).expect("有这台设备").asked)
    }
    /// 设备交来诊断资料的一段。
    pub fn piece(&self, id: &NodeId, p: Piece) {
        self.act(|w| w.devs.iter_mut().find(|d| d.me.id() == *id).expect("有这台设备").c.piece(p));
    }
    pub fn addrs(&self, id: &NodeId) -> Vec<std::net::IpAddr> {
        lock(&self.world).ctl.map().get(id).expect("有这台设备").addrs().collect()
    }
    /// 设备宣告自己能提供什么。
    pub fn offer(&self, id: &NodeId, offer: Offer) {
        self.act(|w| {
            let d = w.devs.iter_mut().find(|d| d.me.id() == *id).expect("有这台设备");
            let local = Local { offer, ..d.c.local().clone() };
            d.c.set_local(local);
        });
    }
    /// 让设备上线或离线。
    pub fn set_online(&self, id: &NodeId, on: bool) {
        self.act(|w| {
            let i = w.devs.iter().position(|d| d.me.id() == *id).expect("有这台设备");
            if on {
                assert!(w.dial(i));
            } else {
                w.devs[i].up = false;
                w.devs[i].c.disconnected();
                w.ctl.disconnected(now(), id);
            }
        });
    }
    /// 不经管理接口，直接在控制器上执行。
    pub fn direct(&self, c: Command) -> Reply {
        self.act(|w| w.ctl.command(now(), c))
    }
    pub fn set_broken(&self, x: bool) {
        lock(&self.world).broken = x;
    }
    pub fn watched(&self) -> Vec<NodeId> {
        lock(&self.watch).iter().filter(|w| *w.1 > Instant::now()).map(|w| *w.0).collect()
    }

    /// 让这台设备答复远程任务：稍等一会儿，交来一个空的 zip。
    pub fn jobs(self: &Arc<Self>, id: NodeId) {
        self.allow_jobs(&id, true);
        let sim = self.clone();
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(Duration::from_secs(1));
                for c in sim.asked(&id) {
                    std::thread::sleep(Duration::from_secs(2 + 60 * c.minutes as u64));
                    let data = [&b"PK\x05\x06"[..], &[0; 18]].concat();
                    sim.piece(&id, Piece { id: c.id, data, last: true, ..Default::default() });
                }
            }
        });
    }
    /// 编造线路指标：只在有人看的时候运行。
    pub fn metrics(self: &Arc<Self>) {
        let sim = self.clone();
        std::thread::spawn(move || {
            let (start, mut rng) = (Instant::now(), Rng(42));
            let mut total: HashMap<(NodeId, NodeId), LinkStats> = HashMap::new();
            let mut last = Instant::now();
            loop {
                {
                    let mut w = lock(&sim.watch);
                    loop {
                        w.retain(|_, t| *t > Instant::now());
                        if !w.is_empty() {
                            break;
                        }
                        w = sim.woken.wait(w).unwrap_or_else(|e| e.into_inner());
                        last = Instant::now();
                    }
                }
                std::thread::sleep(Duration::from_secs(1));
                let Some(api) = sim.api() else { return };
                let secs = last.elapsed().as_secs_f64();
                last = Instant::now();
                let mut up: Vec<NodeId> = lock(&sim.world).members().into_iter().filter(|m| m.1.0).map(|m| m.0).collect();
                up.sort();
                let t = start.elapsed().as_secs_f64();
                for (i, a) in up.iter().enumerate() {
                    for (j, b) in up.iter().enumerate().filter(|x| x.0 != i) {
                        flow(&mut total, (i, *a), (j, *b), t, secs, &mut rng);
                    }
                }
                for id in sim.watched() {
                    let links = up.iter().filter_map(|b| Some((*b, total.get(&(id, *b))?.clone())));
                    api.metrics(&id, start.elapsed().as_millis() as u64, links.collect());
                }
            }
        });
    }
}

/// 从 a 到 b 这一秒里发生的事，记在两端的计数上。每一对的性格由它们的次序决定。
fn flow(total: &mut HashMap<(NodeId, NodeId), LinkStats>, (i, a): (usize, NodeId), (j, b): (usize, NodeId), t: f64, secs: f64, rng: &mut Rng) {
    const PEAK: [f64; 11] = [0.0, 2.0, 0.05, 480.0, 30.0, 0.0, 8.0, 0.4, 95.0, 0.0, 1.0];
    let kind = (i * 7 + j * 3) % 11;
    let (near, far) = (i.min(j), i.max(j));
    if (near + far * 5) % 4 == 3 {
        return; // 这一对没有建立连接
    }
    let peak = PEAK[kind];
    let room = peak.max(PEAK[(j * 7 + i * 3) % 11]).max(50.0) * 1.3; // 两个方向共用一条线路
    let mbps = peak * (0.75 + 0.25 * (t / (5.0 + kind as f64)).sin()) * (0.9 + 0.2 * rng.unit());
    let loss = [0.0, 0.0, 0.03, 0.001, 0.0, 0.12, 0.0][(near * 5 + far) % 7];
    let bytes = (mbps * 125_000.0 * secs) as u64;
    let packets = bytes / 1200 + 2;
    let missed = (packets as f64 * loss * (0.7 + 0.6 * rng.unit())) as u64;
    let gone = missed / 200;
    let fec = loss > 0.002;
    let repair = if fec { (packets as f64 * (loss * 1.6 + 0.02)) as u64 } else { 0 };
    let relayed = (near + far) % 5 == 4;
    let rtt = 8.0 + ((near * 37 + far * 53) % 180) as f64;
    let path = PathStats {
        kind: ["udp", "udp", "tcp", "tls"][(near + far) % 4].into(),
        relay: relayed.then(|| "udp://192.0.2.1:4433".into()),
        mtu: 1436,
        active: true,
        dead: false,
        rtt_ms: rtt * (1.0 + 0.1 * rng.unit()),
        min_ms: rtt,
        mbps: room,
    };
    let count = 1 + (kind == 3) as u32 * 3;
    let shape = |l: &mut LinkStats| {
        (l.up, l.fec, l.count, l.mtu, l.cipher) = (true, fec, count, 1400, "AES-256-GCM".into());
        (l.srtt_ms, l.min_ms, l.mbps) = (path.rtt_ms, path.min_ms, path.mbps * count as f64);
        l.paths = (0..count).map(|k| PathStats { rtt_ms: path.rtt_ms + k as f64, ..path.clone() }).collect();
    };
    let x = total.entry((a, b)).or_default();
    shape(x);
    x.inner_tx += bytes;
    x.wire_tx += bytes + (packets + repair) * 24 + repair * 1200;
    (x.source, x.repair, x.rtx) = (x.source + packets, x.repair + repair, x.rtx + missed / 20);
    let y = total.entry((b, a)).or_default();
    shape(y);
    y.inner_rx += bytes - gone * 1200;
    (y.expected, y.missed, y.gone) = (y.expected + packets, y.missed + missed, y.gone + gone);
    (y.fixed, y.refetched) = (y.fixed + missed - missed / 20, y.refetched + missed / 20 - gone);
}

impl Backend for Sim {
    fn command(&self, c: Command) -> Reply {
        if lock(&self.world).broken && c.changes() {
            return Reply::Error { message: "写不进状态文件".into() };
        }
        if c.changes() { self.direct(c) } else { lock(&self.world).ctl.command(now(), c) }
    }
    fn refresh(&self) {
        *lock(&self.refreshed) += 1;
    }
    fn watch(&self, nodes: &[NodeId], secs: u32) {
        let until = Instant::now() + Duration::from_secs(secs.into());
        lock(&self.watch).extend(nodes.iter().map(|n| (*n, until)));
        self.woken.notify_all();
    }
    fn test_start(&self, t: &TestRequest) -> Result<(), String> {
        let Some(api) = self.api() else { return Err("控制器正在退出。".into()) };
        let t = t.clone();
        std::thread::spawn(move || speed(&api, &t));
        Ok(())
    }
    /// 已经停止的测速，管理接口不再理会后来的样本。
    fn test_stop(&self, _: &str) {}
    /// 开发服务里的设备自己不会答复，由 `jobs` 代劳。
    fn collect(&self, id: &NodeId, c: &Collect) -> Result<(), String> {
        let mut w = lock(&self.world);
        let r = w.ctl.collect(now(), id, c.clone());
        w.pump();
        r
    }
}

fn speed(api: &Api, t: &TestRequest) {
    let mut rng = Rng(t.id.len() as u64 + t.seconds as u64);
    let mut phases = vec![("idle", 1000)];
    if t.direction != Direction::Down {
        phases.push(("up", t.seconds * 1000));
    }
    if t.direction != Direction::Up {
        phases.push(("down", t.seconds * 1000));
    }
    for (phase, ms) in &phases {
        for k in 1..=ms / 250 {
            std::thread::sleep(Duration::from_millis(250));
            let busy = *phase != "idle";
            let mbps = busy.then(|| 940.0 * (1.0 - (-(k as f64) / 3.0).exp()) * (0.96 + 0.05 * rng.unit()));
            let lost = busy.then(|| 0.4 + 0.3 * rng.unit());
            let s =
                TestSample { phase: phase.to_string(), t: k * 250, mbps, rtt_ms: Some(42.0 + 12.0 * rng.unit()), loss: lost, residual: busy.then_some(0.0) };
            api.test_sample(&t.id, s);
        }
    }
    let way = |on: bool| {
        let delay = Some(Delay { min: 42.1, mean: 49.8, p99: 71.3, jitter: 3.1 });
        on.then_some(Way { rate: 921.4, loss: 0.55, after_fec: 0.02, residual: 0.0, repair: 3.1, rtx: 0.1, dropped: 0.0, delay })
    };
    let r = TestResult {
        kind: Some("udp".into()),
        carriers: Some(4),
        relayed: Some(false),
        idle: Some(Delay { min: 42.0, mean: 42.9, p99: 45.0, jitter: 0.6 }),
        up: way(t.direction != Direction::Down),
        down: way(t.direction != Direction::Up),
    };
    api.test_end(&t.id, Ok(r));
}
