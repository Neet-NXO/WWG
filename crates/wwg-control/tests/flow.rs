//! 控制器与许多成员端对接，中间是可以随时断开的可靠流。只用公开接口。
use std::collections::HashMap;
use std::sync::Arc;
use wwg_base::{Prefix, Rng};
use wwg_control::flow::{FLOWS, Flow};
use wwg_control::*;
use wwg_crypto::{Cipher, Identity, Key, NodeId};

const T0: u64 = 1_800_000_000;
const DAY: u64 = 86_400;

struct Dev {
    me: Arc<Identity>,
    c: Client,
    up: bool,
    seen: Vec<Event>,
    saved: String,
}
struct World {
    now: u64,
    root: Arc<Identity>,
    ctl: Controller,
    saved: String,
    doors: Vec<(Via, Key)>,
    devs: Vec<Dev>,
    index: HashMap<NodeId, usize>,
    rng: Rng,
    /// 每次发送时流中断的概率；中断时最后一段只到达一部分。
    cut: f64,
    /// 控制器发出的全部消息，按收件人。
    log: Vec<(NodeId, Notice)>,
    /// 控制器给管理员的提醒。
    warned: Vec<String>,
    waiting: Vec<(NodeId, String)>,
    /// 设备报告的资料。
    infos: Vec<(NodeId, Info)>,
    flows: Vec<(NodeId, Vec<Flow>, u64)>,
    /// 即时指标和测速。
    live: Vec<Action>,
    bytes: usize,
    /// 是否真的生成存盘内容；成员多时很慢，不需要就关掉。
    disk: bool,
}

fn settings() -> Settings {
    Settings { addrs: vec!["udp://ctl.example.com:4433".parse().unwrap()], ..Default::default() }
}
fn local(name: &str) -> Local {
    Local {
        name: name.into(),
        platform: "linux".into(),
        cipher: Cipher::Aes,
        offer: Offer::default(),
        reach: reach("udp://198.51.100.7:1000"),
        bridge: vec![],
        info: Info { os: name.into(), ..Default::default() },
    }
}
fn reach(at: &str) -> Reach {
    Reach { at: vec![at.parse().unwrap()], nat: Nat::Cone, step: 0, carriers: vec![Carrier::Udp] }
}
fn p(s: &str) -> Prefix {
    s.parse().unwrap()
}
fn decode(data: &[u8]) -> Notice {
    let mut f = Framer::new(MAX_NOTICE);
    f.push(data);
    f.pop().unwrap().unwrap().unwrap()
}

impl World {
    fn new(settings: Settings) -> World {
        let root = Arc::new(Identity::generate());
        let ctl = Controller::new(root.clone(), T0, settings).unwrap();
        let mut w = World {
            now: T0,
            root,
            ctl,
            saved: String::new(),
            doors: vec![],
            devs: vec![],
            index: HashMap::new(),
            rng: Rng(7),
            cut: 0.0,
            log: vec![],
            warned: vec![],
            waiting: vec![],
            infos: vec![],
            flows: vec![],
            live: vec![],
            bytes: 0,
            disk: true,
        };
        w.pump();
        w
    }
    fn run(&mut self, c: Command) -> Reply {
        // 命令和应答都要能经 JSON 往返
        let c: Command = serde_json::from_str(&serde_json::to_string(&c).unwrap()).unwrap();
        let r = self.ctl.command(self.now, c);
        assert_eq!(serde_json::from_str::<Reply>(&serde_json::to_string(&r).unwrap()).unwrap(), r);
        self.pump();
        r
    }
    fn ok(&mut self, c: Command) {
        let r = self.run(c);
        assert!(matches!(r, Reply::Done { .. }), "{r:?}");
    }
    fn fails(&mut self, c: Command, why: &str) {
        let Reply::Error { message } = self.run(c) else { panic!("应当失败") };
        assert!(message.contains(why), "{message}");
    }
    fn code(&mut self, minutes: u32, once: bool, approve: bool) -> JoinCode {
        self.tagged(minutes, once, approve, vec![])
    }
    fn tagged(&mut self, minutes: u32, once: bool, approve: bool, tags: Vec<String>) -> JoinCode {
        let Reply::Code { code } = self.run(Command::NewCode { minutes, once, max: Some(0), approve, tags, note: "测试".into() }) else { panic!() };
        code.code.parse().unwrap()
    }
    /// 设备很多时，每 50 台用一张免批准的加入码：每张都有入网限速。
    fn codes(&mut self, devices: usize) -> Vec<JoinCode> {
        (0..devices.div_ceil(50)).map(|_| self.code(0, false, true)).collect()
    }
    fn add(&mut self, code: &JoinCode, name: &str) -> usize {
        self.add_with(Identity::generate(), code, name)
    }
    fn add_with(&mut self, me: Identity, code: &JoinCode, name: &str) -> usize {
        let me = Arc::new(me);
        self.index.insert(me.id(), self.devs.len());
        let c = Client::new(me.id(), code.clone(), local(name));
        self.devs.push(Dev { me, c, up: false, seen: vec![], saved: String::new() });
        self.devs.len() - 1
    }
    /// 加进来并连上，确认已成为成员。
    fn join(&mut self, code: &JoinCode, name: &str) -> usize {
        let i = self.add(code, name);
        assert!(self.dial(i));
        assert!(self.devs[i].c.joined(), "{:?}", self.devs[i].seen);
        i
    }
    /// 用成员端给出的密钥逐把尝试；控制器都不认得时连不上。
    fn dial(&mut self, i: usize) -> bool {
        self.hang_up(i);
        let keys = self.devs[i].c.control_keys(self.now);
        let hit = keys.iter().find_map(|(k, by_code)| self.doors.iter().find(|d| d.1 == *k).map(|d| (d.0, *by_code)));
        let Some((via, by_code)) = hit else { return false };
        assert_eq!(via != Via::Nok, by_code);
        let mut hs = [0; 32];
        wwg_base::random(&mut hs);
        let id = self.id(i);
        self.devs[i].up = true;
        let me = self.devs[i].me.clone();
        self.ctl.connected(self.now, id, via, hs, me.kem_public());
        self.devs[i].c.connected(&hs, by_code, &me);
        self.pump();
        true
    }
    fn hang_up(&mut self, i: usize) {
        let id = self.id(i);
        if std::mem::take(&mut self.devs[i].up) {
            self.ctl.disconnected(self.now, &id);
        }
        self.devs[i].c.disconnected();
    }
    fn id(&self, i: usize) -> NodeId {
        self.devs[i].me.id()
    }
    /// 把双方要做的事做完。
    fn pump(&mut self) {
        loop {
            let mut idle = true;
            while let Some(a) = self.ctl.action() {
                idle = false;
                match a {
                    Action::Save if self.disk => {
                        self.saved = self.ctl.save();
                        Controller::load(self.root.clone(), &self.saved).unwrap(); // 任何时候存的盘都要读得回来
                    }
                    Action::Save => {}
                    Action::Doors => self.doors = self.ctl.doors(self.now),
                    Action::Warn(what) => self.warned.push(what),
                    Action::Waiting { id, name } => self.waiting.push((id, name)),
                    Action::Info { id, info } => self.infos.push((id, info)),
                    Action::Flows { id, flows, lost } => self.flows.push((id, flows, lost)),
                    a @ (Action::Links { .. }
                    | Action::Sample { .. }
                    | Action::Tested { .. }
                    | Action::Piece { .. }
                    | Action::Packed { .. }
                    | Action::Proofs { .. }) => self.live.push(a),
                    Action::Close { id } => {
                        if let Some(&i) = self.index.get(&id) {
                            self.devs[i].up = false;
                            self.devs[i].c.disconnected();
                        }
                    }
                    Action::Send { to, data } => {
                        assert!(data.len() <= 4 + MAX_NOTICE);
                        self.bytes += data.len();
                        self.log.push((to, decode(&data)));
                        let Some(&i) = self.index.get(&to) else { continue };
                        if !self.devs[i].up {
                            continue;
                        }
                        let cut = self.rng.unit() < self.cut;
                        let end = if cut { self.rng.below(data.len() as u64) as usize } else { data.len() };
                        let half = self.rng.below(end as u64 + 1) as usize;
                        self.devs[i].c.input(self.now, &data[..half]);
                        self.devs[i].c.input(self.now, &data[half..end]);
                        if cut {
                            self.hang_up(i);
                        }
                    }
                }
            }
            for i in 0..self.devs.len() {
                while let Some(e) = self.devs[i].c.event() {
                    idle = false;
                    match e {
                        Event::Save if !self.disk => {}
                        Event::Save => {
                            let d = &mut self.devs[i];
                            d.saved = d.c.save();
                            Client::load(d.me.id(), &d.saved, local("a")).unwrap();
                        }
                        Event::Send(data) if self.devs[i].up => {
                            assert!(data.len() <= 4 + MAX_REQUEST);
                            if self.rng.unit() < self.cut {
                                self.hang_up(i);
                            } else {
                                let id = self.id(i);
                                self.ctl.input(self.now, &id, &data);
                            }
                        }
                        Event::Send(_) => {}
                        e => self.devs[i].seen.push(e),
                    }
                }
            }
            if idle {
                return;
            }
        }
    }
    fn step(&mut self, secs: u64) {
        for _ in 0..secs {
            self.now += 1;
            self.tick();
        }
    }
    fn tick(&mut self) -> u64 {
        let next = self.ctl.poll(self.now);
        assert!(next > self.now, "{next} {}", self.now);
        for d in &mut self.devs {
            assert!(d.c.poll(self.now) > self.now);
        }
        self.pump();
        next
    }
    fn seen(&mut self, i: usize) -> Vec<Event> {
        std::mem::take(&mut self.devs[i].seen)
    }
    /// 每个连着的成员，手里的表与控制器完全一致。
    fn check(&self) {
        let map = self.ctl.map();
        for d in self.devs.iter().filter(|d| d.up && d.c.joined()) {
            assert_eq!((d.c.map().version(), d.c.map().members()), (map.version(), map.members()));
        }
    }
    fn names(&self) -> Vec<String> {
        self.ctl.map().members().iter().map(|m| m.name.clone()).collect()
    }
}

#[test]
fn join_with_auto_approval() {
    let mut w = World::new(settings());
    let code = w.tagged(60, false, true, vec!["server".into()]);
    let a = w.join(&code, "Alice 的 MacBook Pro");
    let seen = w.seen(a);
    let kinds: Vec<_> = seen.iter().filter(|e| !matches!(e, Event::Member(_))).collect();
    assert_eq!(kinds, [&Event::Nok, &Event::Net, &Event::Joined]);
    let me = w.devs[a].c.me().unwrap().clone();
    assert_eq!((me.name.as_str(), &me.tags[..]), ("alice-macbook-pro", &["server".to_string()][..]));
    assert_eq!(me.ip4, Some([100, 64, 0, 1].into()));
    let net = w.ctl.map().net();
    assert_eq!((me.mac, me.ip6), (derive_mac(&me.id, 0), derive_ip6(&net, &me.id, 0)));
    assert!(me.mac.0[0] & 3 == 2 && net6(&net).contains(me.ip6.into()) && me.ip6.octets()[0] == 0xFD);

    let b = w.join(&code, "alice macbook-pro");
    let mb = w.devs[b].c.me().unwrap().clone();
    assert_eq!((mb.name.as_str(), mb.ip4), ("alice-macbook-pro-2", Some([100, 64, 0, 2].into())));
    w.step(3);
    w.check();
    assert!(w.seen(a).contains(&Event::Member(mb.id)));
    assert!(w.devs[a].c.map().get(&mb.id).unwrap().online);
    // 断开后，别人能看到它离线
    w.hang_up(b);
    w.step(4);
    assert!(!w.devs[a].c.map().get(&mb.id).unwrap().online);
    // 用 NOK 回来，不再走加入流程
    let from = w.log.len();
    assert!(w.dial(b));
    assert!(!w.log[from..].iter().any(|(_, n)| matches!(n, Notice::Welcome(_) | Notice::Map(_))));
    w.step(4);
    w.check();
}

#[test]
fn manual_approval() {
    let mut w = World::new(settings());
    let code = w.code(0, false, false);
    let [a, b, c] = ["a", "b", "c"].map(|n| w.add(&code, n));
    for i in [a, b, c] {
        assert!(w.dial(i));
        assert_eq!(w.seen(i), [Event::Pending]);
        assert!(!w.devs[i].c.joined());
    }
    let Reply::Pending { devices, offers } = w.run(Command::Pending) else { panic!() };
    assert_eq!((devices.len(), offers.len(), &devices[0].name[..]), (3, 0, "a"));
    // 还在等的又连上来，不再报一次
    assert!(w.dial(a) && w.seen(a) == [Event::Pending]);
    assert_eq!(w.waiting, [(w.id(a), "a".into()), (w.id(b), "b".into()), (w.id(c), "c".into())]);
    // 在线时批准
    w.ok(Command::Approve { node: "a".into(), name: Some("Office".into()) });
    assert!(w.devs[a].c.joined() && w.seen(a).contains(&Event::Joined));
    assert_eq!(w.devs[a].c.me().unwrap().name, "office");
    // 离线时批准，等它回来
    w.hang_up(b);
    let id = w.id(b).to_string();
    w.fails(Command::Approve { node: id[..3].into(), name: None }, "没有找到");
    w.ok(Command::Approve { node: id[..12].into(), name: None });
    assert!(!w.devs[b].c.joined());
    assert!(w.dial(b) && w.devs[b].c.joined());
    // 拒绝
    w.ok(Command::Reject { node: "c".into() });
    assert!(matches!(&w.seen(c)[..], [Event::Denied(r)] if r.contains("拒绝")));
    assert!(!w.devs[c].up && !w.devs[c].c.joined());
    w.fails(Command::Approve { node: "c".into(), name: None }, "没有找到");
    assert_eq!(w.names().len(), 2);
}

/// 已批准但还没有证明身份的连接，不能得到 NOK。
#[test]
fn approval_needs_proof() {
    let mut w = World::new(settings());
    let code = w.code(0, false, false);
    let a = w.add(&code, "a");
    w.dial(a);
    w.hang_up(a);
    let id = w.id(a);
    w.ctl.connected(w.now, id, Via::Code(1), [1; 32], w.devs[a].me.kem_public());
    let from = w.log.len();
    w.ok(Command::Approve { node: "a".into(), name: None });
    assert_eq!(w.log[from..].len(), 0);
}

#[test]
fn expired_code() {
    let mut w = World::new(settings());
    let code = w.code(10, false, true);
    let early = w.add(&code, "early");
    w.dial(early);
    w.hang_up(early);
    let stay = w.add(&code, "stay");
    w.dial(stay);
    w.now += 11 * 60;
    assert!(code.expired(w.now));
    let late = w.add(&code, "late");
    assert!(w.dial(late));
    assert!(matches!(&w.seen(late)[..], [Event::Denied(r)] if r.contains("过期")));
    // 已是成员的不受影响
    assert!(w.devs[early].c.joined() && w.dial(early));
    // 过期很久之后，连密钥都不再认；但还有连接在用这把密钥时除外
    w.hang_up(early);
    w.now += 8 * DAY;
    w.tick();
    assert!(w.dial(late));
    w.hang_up(stay);
    w.tick();
    assert!(!w.dial(late));
    assert_eq!(w.names().len(), 2);
}

#[test]
fn single_use_code() {
    let mut w = World::new(settings());
    let code = w.code(0, true, true);
    // 欢迎消息全部丢失：控制器已记住它，设备自己还不知道
    let a = w.add(&code, "a");
    w.cut = 1.0;
    while w.names().is_empty() {
        w.cut = 0.5;
        w.dial(a);
        w.cut = 1.0;
        if w.devs[a].c.joined() {
            panic!("换一个随机种子");
        }
    }
    w.cut = 0.0;
    // 别人不能再用
    let b = w.add(&code, "b");
    assert!(w.dial(b));
    assert!(matches!(&w.seen(b)[..], [Event::Denied(r)] if r.contains("一次性")));
    // 原来的设备可以重来
    assert!(w.dial(a) && w.devs[a].c.joined());
    assert_eq!(w.names(), ["a"]);
    // 需要批准时，提出加入就算用掉
    let code = w.code(0, true, false);
    let (c, d) = (w.add(&code, "c"), w.add(&code, "d"));
    w.dial(c);
    w.dial(d);
    assert!(matches!(&w.seen(d)[..], [Event::Denied(_)]));
    w.dial(c);
    assert_eq!(w.seen(c), [Event::Pending, Event::Pending]);
    // 离线等了很久才批准，加入密钥仍然认得
    w.hang_up(c);
    w.now += 30 * DAY;
    w.tick();
    w.ok(Command::Approve { node: "c".into(), name: None });
    assert!(w.dial(c) && w.devs[c].c.joined());
    // 作废后，正在用它的连接断开，密钥不再认
    let code = w.code(0, false, false);
    let e = w.add(&code, "e");
    w.dial(e);
    w.ok(Command::DropCode { id: 3 });
    assert!(matches!(&w.seen(e)[..], [Event::Pending, Event::Denied(r)] if r.contains("作废")));
    assert!(!w.dial(e));
    let Reply::Pending { devices, .. } = w.run(Command::Pending) else { panic!() };
    assert!(devices.is_empty());
    w.fails(Command::DropCode { id: 3 }, "没有编号");
}

#[test]
fn forged_join() {
    let mut w = World::new(settings());
    let code = w.code(0, false, true);
    let victim = Identity::generate();
    let thief = Identity::generate();
    let hs = [5; 32];
    let join = |keys: &Identity, signer: &Identity, hs: &[u8; 32]| {
        let (kem, dsa) = (keys.kem_public(), keys.dsa_public());
        let sig = signer.sign(&join_digest(hs, kem, dsa));
        Join { name: "x".into(), platform: "".into(), kem: kem.to_vec(), dsa: dsa.to_vec(), cipher: Cipher::Aes, sig }
    };
    let good = join(&victim, &victim, &hs);
    let mixed = Join { dsa: thief.dsa_public().to_vec(), ..good.clone() };
    let bad = [
        join(&victim, &thief, &hs),       // 拿着别人的公钥，用自己的私钥签
        join(&thief, &thief, &hs),        // 自己的公钥，冒用别人的 NodeID
        join(&victim, &victim, &[6; 32]), // 把别处的签名搬过来
        Join { sig: vec![], ..good.clone() },
        Join { kem: vec![], dsa: vec![], ..good.clone() },
        Join { kem: thief.kem_public().to_vec(), ..good.clone() },
        mixed,
    ];
    for j in bad {
        w.ctl.connected(w.now, victim.id(), Via::Code(1), hs, &j.kem); // 就算握手中证明的就是它自称的那把
        w.ctl.input(w.now, &victim.id(), &encode(&Request::Join(j)));
        let from = w.log.len();
        w.pump();
        assert!(matches!(&w.log[from..], [(_, Notice::Denied { reason })] if reason.contains("核对失败")));
    }
    assert!(w.names().is_empty());
    w.ctl.connected(w.now, victim.id(), Via::Code(1), hs, victim.kem_public());
    w.ctl.input(w.now, &victim.id(), &encode(&Request::Join(good)));
    w.pump();
    assert_eq!(w.names(), ["x"]);
    assert_eq!(w.ctl.kem(&victim.id()), Some(&victim.kem_public()[..]));
    // 来客没有加入之前，别的请求都不理会
    let from = w.log.len();
    w.ctl.connected(w.now, thief.id(), Via::Code(1), hs, thief.kem_public());
    let hello =
        Hello { version: 0, full: true, held: None, nok: 0, platform: "".into(), cipher: Cipher::Aes, offer: Offer::default(), reach: Reach::default() };
    for r in [Request::Hello(hello), Request::Keys { ids: vec![victim.id()] }, Request::Connect { to: victim.id() }] {
        w.ctl.input(w.now, &thief.id(), &encode(&r));
    }
    w.pump();
    assert_eq!(w.log.len(), from);
    // 一直不提出加入就断开
    w.ctl.poll(w.now + 31);
    let mut closed = false;
    while let Some(a) = w.ctl.action() {
        closed |= a == Action::Close { id: thief.id() };
    }
    assert!(closed);
    // 不是成员而拿着 NOK
    w.ctl.connected(w.now, thief.id(), Via::Nok, hs, thief.kem_public());
    assert!(matches!(w.ctl.action(), Some(Action::Send { data, .. }) if matches!(decode(&data), Notice::Removed { .. })));
    let _ = code;
}

/// 几百个成员，边改动边随机断线，最后全部一致；期间只有落后太多的才取全量。
#[test]
fn hundreds_stay_in_sync() {
    let mut w = World::new(settings());
    w.disk = false;
    let codes = w.codes(300);
    for i in 0..300 {
        w.add(&codes[i / 50], &format!("n{i}"));
    }
    w.cut = 0.02;
    for round in 0..60 {
        for _ in 0..30 {
            let i = w.rng.below(300) as usize;
            if !w.devs[i].up {
                w.dial(i);
            }
        }
        let names = w.names();
        let pick = |w: &mut World| names[w.rng.below(names.len() as u64) as usize].clone();
        if round % 3 == 0 {
            let (node, name) = (pick(&mut w), format!("r{round}"));
            w.ok(Command::Rename { node, name });
        }
        if round % 5 == 0 {
            let node = names[1].clone();
            w.run(Command::SetTags { node, tags: vec![format!("t{round}")] });
        }
        if round % 10 == 9 {
            let nodes = vec![pick(&mut w)];
            w.run(Command::Kick { nodes });
        }
        w.step(1 + round % 3);
    }
    w.cut = 0.0;
    for i in 0..300 {
        if !w.devs[i].up && w.devs[i].c.joined() {
            assert!(w.dial(i));
        }
    }
    w.step(10);
    w.check();
    let joined = w.devs.iter().filter(|d| d.c.joined()).count();
    assert!(joined > 200 && joined == w.ctl.map().members().iter().filter(|m| m.online).count(), "{joined}");
    // 有一处改动，每人只收到一条增量
    w.log.clear();
    w.ok(Command::Rename { node: w.names()[0].clone(), name: "last".into() });
    w.step(10);
    assert_eq!(w.log.len(), joined);
    assert!(w.log.iter().all(|(_, n)| matches!(n, Notice::Map(u) if u.base != 0 && u.changed.len() == 1 && u.removed.is_empty())));
    w.check();
}

/// 控制器重启后所有人同时重连：不重发成员表，在线情况合并成几次。
#[test]
fn stampede() {
    let mut w = World::new(settings());
    let codes = w.codes(200);
    w.disk = false;
    for i in 0..200 {
        w.join(&codes[i / 50], &format!("n{i}"));
    }
    w.step(10);
    w.check();
    w.ctl = Controller::load(w.root.clone(), &w.ctl.save()).unwrap();
    assert!(w.ctl.map().members().iter().all(|m| !m.online));
    w.pump();
    w.log.clear();
    w.bytes = 0;
    for i in 0..200 {
        assert!(w.dial(i));
        if i % 50 == 0 {
            w.step(1);
        }
    }
    w.step(10);
    w.check();
    assert!(!w.log.iter().any(|(_, n)| matches!(n, Notice::Map(_) | Notice::Nok { .. })));
    let online = w.log.iter().filter(|(_, n)| matches!(n, Notice::Online { .. })).count();
    assert!(online <= 200 * 4, "{online}");
    assert!(w.bytes < 200 * 2000, "{}", w.bytes);
}

/// 中途有人改动成员表：不接受，并要求全量。
#[test]
fn tampered_map() {
    let mut w = World::new(settings());
    let code = w.code(0, false, true);
    let (a, b) = (w.join(&code, "a"), w.join(&code, "b"));
    w.step(5);
    let mut before = w.devs[a].c.map().members().to_vec();
    before.iter_mut().for_each(|m| m.online = false);
    w.hang_up(a); // 下面直接喂给它
    w.ok(Command::Rename { node: "b".into(), name: "evil".into() });
    w.step(5);
    let Some(Notice::Map(good)) = w.log.iter().rev().map(|(_, n)| n).find(|n| matches!(n, Notice::Map(_))).cloned() else { panic!() };
    assert_eq!((good.base, good.changed.len()), (w.devs[a].c.map().version(), 1));
    let mut own = good.changed[0].clone();
    own.name = "a".into();
    type Edit<'a> = &'a dyn Fn(&mut Update);
    let edits: [Edit; 12] = [
        &|u| u.changed[0].name = "good".into(),
        &|u| u.changed[0].ip4 = Some([100, 64, 0, 9].into()),
        &|u| u.changed[0].routes = vec![p("10.0.0.0/8")],
        &|u| u.changed[0].mac.0[5] ^= 1,
        &|u| u.changed[0].tags = vec!["admin".into()],
        &|u| u.changed.push(own.clone()),
        &|u| u.changed.clear(),
        &|u| u.removed.push(w.devs[a].me.id()),
        &|u| u.expires += 1,
        &|u| u.version += 1,
        &|u| u.sig[7] ^= 1,
        &|u| u.sig.clear(),
    ];
    let me = w.devs[a].me.clone();
    let mut saved = Client::load(me.id(), &w.devs[a].saved, local("a")).unwrap();
    let mut feed = |u: &Update| {
        saved.connected(&[0; 32], false, &me);
        while saved.event().is_some() {}
        saved.input(w.now, &encode(&Notice::Map(u.clone())));
        let mut asked = false;
        while let Some(e) = saved.event() {
            match e {
                Event::Send(d) => {
                    let mut f = Framer::new(MAX_REQUEST);
                    f.push(&d);
                    asked |= matches!(f.pop::<Request>(), Ok(Some(Some(Request::Hello(h)))) if h.full);
                }
                e => panic!("{e:?}"),
            }
        }
        (asked, saved.map().members().to_vec())
    };
    for (i, edit) in edits.iter().enumerate() {
        let mut u = good.clone();
        edit(&mut u);
        assert_eq!(feed(&u), (true, before.clone()), "第 {i} 种");
    }
    // 旧版本、跳版本
    for (base, version) in [(good.base, good.base - 1), (good.base + 1, good.version), (good.base - 1, good.version)] {
        assert_eq!(feed(&Update { base, version, ..good.clone() }), (true, before.clone()));
    }
    // 只有 online 不在签名范围内，改了也不影响核对
    let mut u = good.clone();
    u.changed[0].online ^= true;
    let me = w.devs[a].me.clone();
    let mut c = Client::load(me.id(), &w.devs[a].saved, local("a")).unwrap();
    c.connected(&[0; 32], false, &me);
    c.input(w.now, &encode(&Notice::Map(u)));
    assert_eq!(c.map().members().iter().find(|m| m.id == w.devs[b].me.id()).unwrap().name, "evil");

    // 真的连上去，坏的增量之后能自己恢复
    assert!(w.dial(a));
    w.step(5);
    w.check();
    let mut u = good.clone();
    (u.base, u.version) = (w.ctl.map().version(), w.ctl.map().version() + 5);
    w.log.clear();
    w.devs[a].c.input(w.now, &encode(&Notice::Map(u)));
    w.pump();
    assert!(w.log.iter().any(|(_, n)| matches!(n, Notice::Map(u) if u.base == 0)));
    w.ok(Command::Rename { node: "evil".into(), name: "b".into() });
    w.step(5);
    w.check();
    assert!(!w.seen(a).iter().any(|e| matches!(e, Event::Warning(_))));
}

#[test]
fn kick_rotates_nok() {
    let mut w = World::new(settings());
    let code = w.code(0, false, true);
    let [a, b, c, d] = ["a", "b", "c", "d"].map(|n| w.join(&code, n));
    w.step(5);
    w.hang_up(d); // 离线的成员稍后也要能跟上
    let old = w.devs[a].c.noks(w.now);
    assert_eq!(old.len(), 1);
    for i in [a, b, c] {
        w.seen(i);
    }
    let gone = [w.id(b), w.id(c)];
    w.ok(Command::Kick { nodes: vec!["b".into(), "c".into()] });
    // 立即生效，不等合并
    let seen = w.seen(a);
    assert!(gone.iter().all(|id| seen.contains(&Event::Gone(*id))) && seen.contains(&Event::Nok));
    for i in [b, c] {
        assert!(matches!(&w.seen(i)[..], [Event::Removed(_)]));
        assert!(!w.devs[i].c.joined() && w.devs[i].c.noks(w.now).is_empty() && w.devs[i].c.me().is_none());
    }
    // 只轮换了一次；被踢的人没有得到新的
    let both = w.devs[a].c.noks(w.now);
    assert_eq!((both.len(), &both[0]), (2, &old[0]));
    let nok_to_gone = w.log.iter().any(|(to, n)| gone.contains(to) && matches!(n, Notice::Nok { .. }));
    assert!(!nok_to_gone);
    // 稍后启用新的，24 小时后停用旧的
    w.step(61);
    assert_eq!(w.devs[a].c.noks(w.now), [both[1].clone(), both[0].clone()]);
    assert_eq!(w.ctl.noks().live(w.now), w.devs[a].c.noks(w.now));
    assert_eq!(w.doors[0], (Via::Nok, both[1].clone()));
    w.now += DAY;
    w.tick();
    assert_eq!(w.devs[a].c.noks(w.now), [both[1].clone()]);
    // 离线的成员拿着过期的 NOK 也能回来
    assert_eq!(w.devs[d].c.noks(w.now), old);
    assert!(w.dial(d));
    assert_eq!(w.devs[d].c.noks(w.now), [both[1].clone()]);
    w.step(5);
    w.check();
    // 被踢的人用旧的 NOK 连上，得到明确的答复；用可重用的加入码回来，要重新批准
    let hs = [1; 32];
    w.ctl.connected(w.now, w.id(b), Via::Nok, hs, w.devs[b].me.kem_public());
    let from = w.log.len();
    w.pump();
    assert!(matches!(&w.log[from..], [(_, Notice::Removed { .. })]));
    assert!(w.dial(b));
    assert_eq!(w.seen(b), [Event::Pending]);
    w.ok(Command::Approve { node: "b".into(), name: None });
    assert!(w.devs[b].c.joined());
    w.step(5);
    w.check();
    // 没拿到最新 NOK 的成员被踢，不必再轮换
    w.hang_up(d);
    w.ok(Command::Rotate);
    let n = w.ctl.noks().latest();
    w.ok(Command::Kick { nodes: vec!["d".into()] });
    assert_eq!(w.ctl.noks().latest(), n);
    w.fails(Command::Kick { nodes: vec!["d".into()] }, "没有找到");
}

#[test]
fn nok_rotates_on_schedule_and_map_is_renewed() {
    let mut w = World::new(Settings { rotate_days: 10, ..settings() });
    let code = w.code(0, false, true);
    let (a, b) = (w.join(&code, "a"), w.join(&code, "b"));
    w.step(3);
    w.hang_up(b);
    let (first, end) = (w.ctl.noks().latest(), w.now + 100 * DAY);
    let mut wakes = 0;
    while w.now < end {
        w.now = w.tick().min(w.now + 3 * DAY);
        wakes += 1;
    }
    w.tick();
    assert!((9..=10).contains(&(w.ctl.noks().latest() - first)));
    assert!(wakes < 200, "{wakes}"); // 空闲时很少醒来
    w.check();
    assert!(w.devs[a].c.valid(w.now) && w.devs[a].c.map().expires() > w.now + 25 * DAY);
    // 离线的一方，成员表已过期，只提醒一次；时钟曾经错过又改正，不影响下一次提醒
    let mut c = Client::load(w.id(a), &w.devs[a].saved, local("a")).unwrap();
    for (at, times) in [(w.now + 40 * DAY, 1), (w.now + 41 * DAY, 0), (w.now, 0), (w.now + 40 * DAY, 1)] {
        c.poll(at);
        assert_eq!(std::iter::from_fn(|| c.event()).filter(|e| *e == Event::Expired).count(), times);
    }
    assert!(!w.devs[b].c.valid(w.now));
    assert_eq!(w.seen(b).iter().filter(|e| **e == Event::Expired).count(), 1);
    assert!(w.dial(b) && w.devs[b].c.valid(w.now));
    w.step(5);
    w.check();
}

#[test]
fn addresses_run_out() {
    let mut w = World::new(Settings { pool: Some(p("10.9.0.0/30")), ..settings() });
    let code = w.code(0, false, true);
    let ip = |w: &World, i: usize| w.devs[i].c.me().unwrap().ip4.unwrap().octets()[3];
    let (a, b) = (w.join(&code, "a"), w.join(&code, "b"));
    assert_eq!((ip(&w, a), ip(&w, b)), (1, 2)); // 避开网络号和广播地址
    let c = w.add(&code, "c");
    w.dial(c);
    assert!(matches!(&w.seen(c)[..], [Event::Denied(r)] if r.contains("用完")));
    // 没有加入成，一次性的加入码不算用掉
    let single = w.code(0, true, true);
    let c = w.add(&single, "c");
    w.dial(c);
    w.ok(Command::Kick { nodes: vec!["a".into()] });
    assert!(w.dial(c) && ip(&w, c) == 1);
    // 改地址
    w.fails(Command::SetIp { node: "c".into(), ip4: [10, 9, 0, 2].into() }, "已分配");
    w.fails(Command::SetIp { node: "c".into(), ip4: [10, 9, 0, 3].into() }, "不是地址池");
    w.fails(Command::SetIp { node: "c".into(), ip4: [10, 9, 1, 1].into() }, "不是地址池");
    // 换地址池：太小、公网、过大都不行
    for (pool, why) in [("8.8.8.0/24", "私有"), ("10.0.0.0/31", "私有"), ("10.0.0.0/7", "私有"), ("fd00::/64", "私有")] {
        w.fails(Command::Configure { settings: Settings { pool: Some(p(pool)), ..settings() } }, why);
    }
    w.ok(Command::Configure { settings: Settings { pool: Some(p("10.9.0.0/24")), ..settings() } });
    assert_eq!((ip(&w, b), ip(&w, c)), (2, 1)); // 仍在池内的不动
    for i in 0..10 {
        w.join(&code, &format!("x{i}"));
    }
    w.fails(Command::Configure { settings: Settings { pool: Some(p("10.8.0.0/29")), ..settings() } }, "太小");
    assert_eq!(w.ctl.settings().pool, Some(p("10.9.0.0/24")));
    w.ok(Command::SetIp { node: "c".into(), ip4: [10, 9, 0, 77].into() });
    w.step(5);
    w.check();
    // 只用 IPv6
    w.ok(Command::Configure { settings: Settings { pool: None, ..settings() } });
    w.step(5);
    w.check();
    assert!(w.ctl.map().members().iter().all(|m| m.ip4.is_none()));
    assert_eq!(w.devs[b].c.net().pool, None);
    w.join(&code, "six");
}

#[test]
fn routes_and_exits() {
    let auto = Auto { tag: Some("office".into()), routes: vec![p("10.0.0.0/8")], exit: false, relay: true, ..Default::default() };
    let mut w = World::new(Settings { auto: vec![auto], ..settings() });
    let (plain, office) = (w.code(0, false, true), w.tagged(0, false, true, vec!["office".into()]));
    let (a, b, c) = (w.join(&plain, "a"), w.join(&plain, "b"), w.join(&office, "c"));
    let offer = |routes: &[&str], v4, v6, relay| Offer { routes: routes.iter().map(|r| p(r)).collect(), exit: Exit { v4, v6 }, relay, ..Default::default() };
    let set = |w: &mut World, i: usize, offer: Offer| {
        w.devs[i].c.set_local(Local { offer, ..local("x") });
        w.pump();
        w.step(5);
        w.check();
    };
    let get = |w: &World, i: usize| w.ctl.map().get(&w.id(i)).unwrap().clone();
    // 地址池里的、特殊的网段和默认路由都不收
    set(
        &mut w,
        a,
        offer(
            &["192.168.1.0/24", "10.1.0.0/16", "100.64.0.2/32", "0.0.0.0/0", "0.0.0.0/1", "127.0.0.0/8", "224.0.0.0/4", "::/0", "fe80::/64"],
            true,
            false,
            true,
        ),
    );
    assert!(get(&w, a).routes.is_empty() && !get(&w, a).exit.any() && !get(&w, a).relay);
    let Reply::Pending { offers, .. } = w.run(Command::Pending) else { panic!() };
    assert_eq!((offers.len(), &offers[0].offer), (1, &offer(&["192.168.1.0/24", "10.1.0.0/16"], true, false, true)));
    // 分项批准
    let grant = |routes: &[&str], exit, relay| Grant { routes: routes.iter().map(|r| p(r)).collect(), exit, relay, ..Default::default() };
    w.ok(Command::Grant { node: "a".into(), grant: grant(&["192.168.0.0/16"], true, false) });
    assert_eq!((get(&w, a).routes, get(&w, a).exit, get(&w, a).relay), (vec![p("192.168.1.0/24")], Exit { v4: true, v6: false }, false));
    w.fails(Command::Grant { node: "a".into(), grant: grant(&["100.64.0.0/16"], false, false) }, "不能批准");
    w.fails(Command::Grant { node: "b".into(), grant: Grant::default() }, "没有宣告");
    // 其余的一并批准
    let Reply::Done { message } = w.run(Command::Grant { node: "a".into(), grant: Grant::default() }) else { panic!() };
    assert_eq!(message, "已批准 192.168.1.0/24、10.1.0.0/16、出口、中继");
    assert_eq!((get(&w, a).routes.len(), get(&w, a).relay), (2, true));
    // 自动批准：只看标签相符的、范围内的
    set(&mut w, c, offer(&["10.1.0.0/16", "172.16.0.0/12"], false, true, false));
    assert_eq!((get(&w, c).routes, get(&w, c).exit.any()), (vec![p("10.1.0.0/16")], false));
    // 同一网段两个提供者；出口只收选中的；自己的地址只认本人
    let (ia, ic, me) = (w.id(a), w.id(c), w.id(b));
    let map = w.devs[b].c.map();
    let t = map.lpm(vec![], |m, r| (m.id != me && (!r.is_default() || m.id == ia)).then_some(m.id));
    let mut both = [ia, ic];
    both.sort();
    let at = |s: &str| t.lookup(s.parse().unwrap()).to_vec();
    assert_eq!((at("10.1.2.3"), at("192.168.1.9"), at("8.8.8.8")), (both.to_vec(), vec![ia], vec![ia]));
    assert_eq!((at("100.64.0.3"), at("100.64.0.2"), at("2001:db8::1")), (vec![ic], vec![ia], vec![]));
    assert_eq!(at(&get(&w, c).ip6.to_string()), [ic]);
    assert!(get(&w, a).owns("192.168.1.9".parse().unwrap()) && !get(&w, a).owns("8.8.8.8".parse().unwrap()));
    // 撤销之后，重连、重发同样的宣告都不会又自动批准
    w.fails(Command::Revoke { node: "a".into(), grant: grant(&["192.168.1.0/24"], false, false) }, "请撤销 192.168.0.0/16");
    w.fails(Command::Revoke { node: "a".into(), grant: grant(&["1.0.0.0/8"], false, false) }, "没有批准过");
    w.ok(Command::Revoke { node: "c".into(), grant: grant(&["10.1.0.0/16"], false, false) });
    assert!(w.dial(c) && get(&w, c).routes.is_empty());
    // 不再宣告就从表里去掉，批准仍然有效
    set(&mut w, a, Offer::default());
    assert!(get(&w, a).routes.is_empty() && !get(&w, a).exit.any());
    set(&mut w, a, offer(&["192.168.1.0/24"], true, true, false));
    assert_eq!((get(&w, a).routes.len(), get(&w, a).exit.v6), (1, true));
    // 网段与新的地址池重叠
    w.ok(Command::Configure { settings: Settings { pool: Some(p("192.168.0.0/16")), ..settings() } });
    assert!(get(&w, a).routes.is_empty());
}

#[test]
fn bridge_hosts() {
    let mut w = World::new(settings());
    let code = w.code(0, false, true);
    let (a, b) = (w.join(&code, "a"), w.join(&code, "b"));
    let mac = |n: u8| Mac([0, 1, 2, 3, 4, n]);
    let ip = |n: u8| std::net::IpAddr::from([192, 168, 1, n]);
    let mb = w.ctl.map().get(&w.id(b)).unwrap().clone();
    let set = |w: &mut World, i: usize, bridge: Vec<_>| {
        let offer = Offer { routes: vec![p("192.168.1.0/24")], ..Default::default() };
        w.devs[i].c.set_local(Local { offer, bridge, ..local("x") });
        w.pump();
        w.step(5);
        w.check();
        w.ctl.map().get(&w.id(i)).unwrap().bridge.clone()
    };
    let hosts = vec![
        (ip(1), mac(1)),
        (ip(2), mac(2)),
        (ip(2), mac(3)),                   // 同一地址报了两次
        ([192, 168, 2, 1].into(), mac(4)), // 不在网段内
        (mb.ip4.unwrap().into(), mac(5)),  // 冒充成员的地址
        (ip(6), mb.mac),                   // 冒充成员的 MAC
        (ip(7), Mac([0xFF; 6])),           // 广播
        (ip(8), Mac([0; 6])),
    ];
    assert!(set(&mut w, a, hosts.clone()).is_empty()); // 网段还没有批准
    // 批准全部网段也不包括桥接，要单独批准；管理员看得到有人在等
    w.ok(Command::Grant { node: "a".into(), grant: Grant::default() });
    assert!(set(&mut w, a, hosts).is_empty());
    let Reply::Pending { offers, .. } = w.run(Command::Pending) else { panic!() };
    assert_eq!((offers.len(), offers[0].bridge, &offers[0].offer), (1, 8, &Offer::default()));
    let bridge = Grant { bridge: true, ..Default::default() };
    w.ok(Command::Grant { node: "a".into(), grant: bridge.clone() });
    w.step(3);
    assert_eq!(w.devs[b].c.map().get(&w.id(a)).unwrap().bridge, [(ip(1), mac(1)), (ip(2), mac(2))]);
    let Reply::Pending { offers, .. } = w.run(Command::Pending) else { panic!() };
    assert!(offers.is_empty());
    // 另一台桥接同一个内网：地址和 MAC 都归先登记的，后来的不收，并且提醒管理员
    set(&mut w, b, vec![]);
    w.ok(Command::Grant { node: "b".into(), grant: Grant { routes: vec![p("192.168.1.0/24")], ..bridge.clone() } });
    assert!(w.warned.is_empty());
    let clash = vec![(ip(1), mac(9)), (ip(9), mac(2)), (ip(2), mac(2)), (ip(3), mac(3)), (ip(4), mac(3)), (ip(5), Mac([1, 0, 0x5E, 0, 0, 1]))];
    assert_eq!(set(&mut w, b, clash), [(ip(3), mac(3)), (ip(4), mac(3))]);
    assert!(matches!(&w.warned[..], [x] if x.starts_with("b ") && x.contains("4 个")), "{:?}", w.warned);
    // 设备从 a 的网桥搬到 b 的：a 撤下之后，b 早先的登记随即生效
    let moved = |w: &World| w.ctl.map().get(&w.id(b)).unwrap().bridge.contains(&(ip(2), mac(2)));
    assert!(!moved(&w));
    set(&mut w, a, vec![(ip(1), mac(1))]);
    assert!(moved(&w));
    // 太多的登记略去一部分，而不是让消息超长
    let many = (0..5000u32).map(|i| ([192, 168, 1, i as u8].into(), Mac([2, 1, 0, 0, (i >> 8) as u8, i as u8]))).collect();
    assert_eq!(set(&mut w, a, many).len(), 252); // 192.168.1.2 到 .4、.9 属于 b
    assert!(w.devs[a].up);
    // 撤销之后立即从表里去掉；旧版本存的盘没有这一项，等于没有批准，读入时就去掉
    let mut old: serde_json::Value = serde_json::from_str(&w.ctl.save()).unwrap();
    old["nodes"].as_array_mut().unwrap().iter_mut().for_each(|n| drop(n["grant"].as_object_mut().unwrap().remove("bridge")));
    let mut c = Controller::load(w.root.clone(), &old.to_string()).unwrap();
    c.poll(w.now);
    assert!(c.map().members().iter().all(|m| m.bridge.is_empty()) && c.map().version() > w.ctl.map().version());
    w.ok(Command::Revoke { node: "a".into(), grant: bridge.clone() });
    w.step(3);
    assert!(w.devs[b].c.map().get(&w.id(a)).unwrap().bridge.is_empty());
    w.ok(Command::Grant { node: "a".into(), grant: bridge });
    assert_eq!(w.member(a).bridge.len(), 251); // a 被撤销期间，.1 也归了 b
    // 停止桥接
    assert!(set(&mut w, a, vec![]).is_empty());
}

#[test]
fn connect_exchanges_endpoints() {
    let mut w = World::new(settings());
    w.ctl.set_site(w.now, Site { reflect: vec![1, 2], relay: reach("udp://203.0.113.1:9").at });
    let code = w.code(0, false, true);
    let (a, b) = (w.join(&code, "a"), w.join(&code, "b"));
    w.step(5);
    assert_eq!((&w.devs[a].c.net().reflect[..], w.devs[a].c.net().relays.len()), (&[1, 2][..], 1));
    let new = Reach { nat: Nat::Symmetric, ..reach("tcp://198.51.100.9:77") };
    w.devs[b].c.set_local(Local { reach: new.clone(), ..local("b") });
    w.pump();
    w.seen(a);
    w.seen(b);
    let (ia, ib) = (w.id(a), w.id(b));
    let go = |w: &mut World, i: usize, to: NodeId| {
        assert!(w.devs[i].c.connect(to));
        w.pump();
    };
    go(&mut w, a, ib);
    let [Event::Peer(pa)] = &w.seen(a)[..] else { panic!() };
    let [Event::Peer(pb)] = &w.seen(b)[..] else { panic!() };
    assert_eq!((pa.id, pa.online, &pa.reach), (ib, true, &new));
    assert_eq!((pb.id, pb.online, &pb.reach), (ia, true, &local("a").reach));
    assert!(pa.relays == pb.relays && pa.relays[0].id == w.root.id());
    // 短时间内再要，只回答请求者，不再打扰对方
    go(&mut w, a, ib);
    assert_eq!((w.seen(a).len(), w.seen(b).len()), (1, 0));
    w.step(11);
    go(&mut w, a, ib);
    assert_eq!(w.seen(b).iter().filter(|e| matches!(e, Event::Peer(_))).count(), 1);
    // 刚加入的成员马上来连：对方先得到它的记录
    let c = w.join(&code, "c");
    let ic = w.id(c);
    assert!(w.devs[b].c.map().get(&ic).is_none());
    go(&mut w, c, ib);
    assert!(w.seen(b).iter().any(|e| matches!(e, Event::Peer(p) if p.id == ic)));
    assert!(w.devs[b].c.map().get(&ic).is_some());
    // 对方离线：给出最后的端点
    w.hang_up(b);
    w.seen(a);
    w.step(11);
    w.seen(a);
    go(&mut w, a, ib);
    assert!(matches!(&w.seen(a)[..], [Event::Peer(p)] if !p.online && p.reach == new));
    go(&mut w, a, NodeId([9; 32]));
    assert!(matches!(&w.seen(a)[..], [Event::NoPeer { id: NodeId([9, ..]), .. }]));
    // 限速
    w.seen(c);
    for _ in 0..300 {
        w.devs[a].c.connect(ic);
    }
    w.pump();
    let refused = w.seen(a).iter().filter(|e| matches!(e, Event::NoPeer { .. })).count();
    assert!((90..=110).contains(&refused), "{refused}");
    assert!(w.seen(c).iter().filter(|e| matches!(e, Event::Peer(_))).count() <= 1);
    w.step(30);
    assert!(w.devs[a].up);
    // 公钥
    assert!(w.devs[a].c.want_keys(&[ib, NodeId([9; 32])]));
    w.pump();
    let seen = w.seen(a);
    let kem = w.devs[b].me.kem_public().to_vec();
    assert!(seen.contains(&Event::PublicKey(PublicKey { id: ib, kem })) && seen.iter().any(|e| matches!(e, Event::NoPeer { .. })));
    assert!(!w.devs[b].c.connect(ia) && !w.devs[b].c.want_keys(&[ia]));
}

/// 自报的端点里不该有的都去掉，否则能让别人向本机、组播或隧道内的地址打洞。
#[test]
fn endpoints_are_filtered() {
    let mut w = World::new(settings());
    let code = w.code(0, false, true);
    let a = w.join(&code, "a");
    let at = ["udp://127.0.0.1:5", "udp://0.0.0.0:5", "udp://[::1]:5", "udp://255.255.255.255:5", "udp://224.0.0.1:5", "udp://100.64.0.9:5"];
    let at = at.iter().chain(&["udp://1.1.1.1:0", "udp://[fe80::1]:5", "udp://[::ffff:127.0.0.1]:5", "udp://[::ffff:1.2.3.4]:5", "udp://1.2.3.4:5"]);
    let mut at: Vec<Endpoint> = at.map(|s| s.parse().unwrap()).collect();
    at.extend((0..50).map(|i| format!("udp://10.0.0.1:{}", 100 + i).parse::<Endpoint>().unwrap()));
    w.ctl.input(w.now, &w.id(a), &encode(&Request::Endpoints(Reach { at, ..Default::default() })));
    let Reply::Members { members } = w.run(Command::Members) else { panic!() };
    let got = &members[0].reach.at;
    // 端点是自己报的，可能是别人的地址：同一地址最多收 4 个，免得成倍地打向它
    assert_eq!((got.len(), got[0].to_string(), got[1].to_string()), (5, "udp://1.2.3.4:5".into(), "udp://10.0.0.1:100".into()));
    let at = (0..50).map(|i| format!("udp://10.0.0.{i}:{i}5").parse::<Endpoint>().unwrap()).collect();
    w.ctl.input(w.now, &w.id(a), &encode(&Request::Endpoints(Reach { at, ..Default::default() })));
    let Reply::Members { members } = w.run(Command::Members) else { panic!() };
    assert_eq!(members[0].reach.at.len(), 16);
    // IPv6 换后缀还是同一条线路：同一个 /64 合起来最多 8 个，先留 UDP
    let at = (0..50).map(|i| format!("{}://[2600:1::{i:x}]:5", if i < 6 { "tcp" } else { "udp" }).parse::<Endpoint>().unwrap());
    let at = at.chain(["udp://[2600:1:0:1::1]:5".parse().unwrap()]).collect();
    w.ctl.input(w.now, &w.id(a), &encode(&Request::Endpoints(Reach { at, ..Default::default() })));
    let Reply::Members { members } = w.run(Command::Members) else { panic!() };
    let got = &members[0].reach.at;
    assert!(got.len() == 9 && got.iter().all(|e| e.carrier == Carrier::Udp), "{got:?}");
}

#[test]
fn state_survives_restart() {
    let mut w = World::new(settings());
    let (code, manual) = (w.code(0, false, true), w.code(0, true, false));
    let (a, b) = (w.join(&code, "a"), w.join(&code, "b"));
    let c = w.add(&manual, "c");
    w.dial(c);
    w.step(5);
    // 两边都从存盘恢复
    let old = w.saved.clone();
    w.ctl = Controller::load(w.root.clone(), &old).unwrap();
    assert_eq!(w.ctl.save(), Controller::load(w.root.clone(), &w.ctl.save()).unwrap().save());
    for i in [a, b] {
        let d = &mut w.devs[i];
        let before = d.c.map().members().to_vec();
        d.c = Client::load(d.me.id(), &d.saved, local("a")).unwrap();
        d.up = false;
        assert!(d.c.joined() && d.c.valid(w.now) && d.c.map().members().iter().zip(&before).all(|(x, y)| x.id == y.id && !x.online));
        assert!(w.dial(i));
    }
    w.devs[c].up = false;
    assert!(w.dial(c));
    w.ok(Command::Approve { node: "c".into(), name: None });
    w.step(5);
    w.check();
    // 控制器退回到旧备份：成员的版本更新，仍要能一致。备份之后加入的成员已不被认识
    w.ctl = Controller::load(w.root.clone(), &old).unwrap();
    for i in [a, b, c] {
        w.devs[i].up = false;
        w.dial(i);
    }
    w.step(5);
    w.check();
    assert!(w.devs[a].up && w.devs[b].up && w.devs[a].c.map().members().len() == 2 && !w.devs[c].c.joined());
    assert!(!w.seen(a).iter().any(|e| matches!(e, Event::Warning(_))));
    // 别的身份、改动过的内容都不接受
    let other = Arc::new(Identity::generate());
    assert!(Controller::load(other.clone(), &old).err().unwrap().contains("另一个网络"));
    assert!(Client::load(other.id(), &w.devs[a].saved, local("a")).err().unwrap().contains("另一台设备"));
    for (from, to) in [("\"format\":1", "\"format\":9"), ("\"name\":\"a\"", "\"name\":\"z\""), ("100.64.0.1", "100.64.0.7")] {
        assert!(old.contains(from));
        assert!(Controller::load(w.root.clone(), &old.replace(from, to)).is_err(), "{from}");
        assert!(Client::load(w.id(a), &w.devs[a].saved.replace(from, to), local("a")).is_err(), "{from}");
    }
}

/// 离线太久，NOK 已全部换过：用加入码回来，身份和地址不变。
#[test]
fn return_by_code() {
    let mut w = World::new(settings());
    let code = w.code(0, false, true);
    let (a, b) = (w.join(&code, "a"), w.join(&code, "b"));
    w.step(3);
    w.hang_up(b);
    for _ in 0..40 {
        w.now += 2 * DAY;
        w.ok(Command::Rotate);
        w.tick();
    }
    let ip = w.devs[b].c.me().unwrap().ip4;
    w.seen(b);
    assert!(w.dial(b));
    assert!(w.seen(b).contains(&Event::Joined) && w.devs[b].c.me().unwrap().ip4 == ip);
    w.step(5);
    w.check();
    assert_eq!(w.names().len(), 2);
    // 状态是最新的也可以重新加入（用户又执行了一次 join）
    let me = w.devs[a].me.clone();
    w.hang_up(a);
    w.ctl.connected(w.now, me.id(), Via::Code(1), [3; 32], me.kem_public());
    w.devs[a].up = true;
    w.devs[a].c.connected(&[3; 32], true, &me);
    w.seen(a);
    w.pump();
    assert!(w.seen(a).contains(&Event::Joined));
    w.step(5);
    w.check();
}

/// 设备的时钟快了几个月：说明原因，不要反复重试。
#[test]
fn wrong_clock() {
    let mut w = World::new(settings());
    let code = w.code(0, false, true);
    let (a, b) = (w.join(&code, "a"), w.join(&code, "b"));
    w.hang_up(a);
    w.now += 5;
    let me = w.devs[a].me.clone();
    w.ctl.connected(w.now, me.id(), Via::Nok, [0; 32], me.kem_public());
    let mut c = Client::load(me.id(), &w.devs[a].saved, local("a")).unwrap();
    c.connected(&[0; 32], false, &me);
    w.ok(Command::Rename { node: "b".into(), name: "bb".into() });
    let (mut warned, mut sent, late) = (0, 0, w.now + 90 * DAY);
    for _ in 0..20 {
        while let Some(e) = c.event() {
            match e {
                Event::Send(d) => {
                    w.ctl.input(w.now, &me.id(), &d);
                    sent += 1;
                }
                Event::Warning(s) => {
                    assert!(s.contains("时间"));
                    warned += 1;
                }
                _ => {}
            }
        }
        while let Some(x) = w.ctl.action() {
            if let Action::Send { to, data } = x
                && to == me.id()
            {
                c.input(late, &data);
            }
        }
    }
    assert!((1..=2).contains(&warned) && sent <= 2, "{warned} {sent}");
    // 控制器的时间被往回调，推送也不会停很久
    w.now -= 30 * DAY;
    w.tick();
    w.ok(Command::Rename { node: "bb".into(), name: "b".into() });
    w.step(10);
    assert_eq!(w.devs[b].c.me().unwrap().name, "b");
}

#[test]
fn many_members_need_several_messages() {
    // 每条记录都很大时，全量要拆开
    let mut w = World::new(settings());
    let code = w.code(0, false, true);
    w.disk = false;
    let n = 30;
    for i in 0..n {
        let i = w.join(&code, &format!("n{i}"));
        let offer = Offer { routes: vec![p("192.168.0.0/16")], ..Default::default() };
        let bridge = (0..512).map(|h| ([192, 168, (i * 2 + h / 256) as u8, h as u8].into(), Mac([2, 0, 0, i as u8, (h / 256) as u8, h as u8]))).collect();
        w.devs[i].c.set_local(Local { offer, bridge, ..local("x") });
        w.pump();
        w.ok(Command::Grant { node: w.id(i).to_string(), grant: Grant { bridge: true, routes: vec![p("192.168.0.0/16")], ..Default::default() } });
    }
    w.step(5);
    w.check();
    assert_eq!(w.ctl.map().members()[7].bridge.len(), 512);
    w.log.clear();
    let i = w.join(&code, "last");
    let id = w.id(i);
    let parts = w.log.iter().filter(|(to, m)| *to == id && matches!(m, Notice::Map(_))).count();
    assert!(parts > 2, "{parts}");
    // 增量也会拆开，其中有移除
    w.hang_up(i);
    w.ok(Command::Kick { nodes: vec![w.id(0).to_string()] });
    for d in 1..n - 3 {
        w.ok(Command::SetTags { node: w.id(d).to_string(), tags: vec!["t".into()] });
    }
    w.log.clear();
    w.seen(i);
    w.dial(i);
    w.step(3);
    let bases = w.log.iter().filter_map(|(to, m)| if let Notice::Map(u) = m { (*to == id).then_some(u.base) } else { None });
    let bases: Vec<u64> = bases.collect();
    assert!(bases.len() > 2 && !bases.contains(&0), "{bases:?}");
    assert!(w.seen(i).contains(&Event::Gone(w.id(0))));
    w.check();
    // 收到一半断开，重来
    w.cut = 0.15;
    let j = w.add(&code, "slow");
    while !w.devs[j].c.joined() {
        w.dial(j);
    }
    w.cut = 0.0;
    w.dial(j);
    w.step(5);
    w.check();
}

#[test]
fn random_bytes_never_panic() {
    let mut w = World::new(settings());
    let code = w.code(0, false, true);
    let (a, b) = (w.join(&code, "a"), w.join(&code, "b"));
    w.step(5);
    let (ia, ib) = (w.id(a), w.id(b));
    let mut rng = Rng(11);
    let hello = Hello {
        version: 5,
        full: false,
        held: None,
        nok: 1,
        platform: "x".into(),
        cipher: Cipher::ChaCha,
        offer: Offer { routes: vec![p("10.0.0.0/8")], exit: Exit { v4: true, v6: true }, relay: true, ..Default::default() },
        reach: reach("udp://1.2.3.4:5"),
    };
    let requests = [
        encode(&Request::Hello(hello)),
        encode(&Request::Connect { to: ib }),
        encode(&Request::Keys { ids: vec![ib, ia] }),
        encode(&Request::Bridge { hosts: vec![([10, 1, 2, 3].into(), Mac([2; 6]))] }),
        encode(&Request::Endpoints(reach("tcp://[2001:db8::1]:5"))),
    ];
    let notices: Vec<Vec<u8>> = w.log.iter().filter(|(to, _)| *to == ia).map(|(_, n)| encode(n)).collect();
    let mangle = |rng: &mut Rng, good: &[u8]| -> Vec<u8> {
        if rng.below(4) == 0 {
            return (0..rng.below(300)).map(|_| rng.next() as u8).collect();
        }
        let mut b = good.to_vec();
        for _ in 0..rng.below(3) {
            let i = 4 + rng.below(b.len() as u64 - 4) as usize;
            b[i] = b"0123456789-.:/\"[]{},eftrx"[rng.below(25) as usize];
        }
        b
    };
    let mut c = Client::load(ia, &w.devs[a].saved, local("a")).unwrap();
    for i in 0..4000u64 {
        w.now += i % 2;
        if i % 5 == 0 {
            let via = if i % 3 == 0 { Via::Code(1) } else { Via::Nok };
            w.ctl.connected(w.now, ia, via, [0; 32], w.devs[a].me.kem_public());
            c.connected(&[0; 32], i % 3 == 0, &w.devs[a].me);
        }
        let good = &requests[rng.below(5) as usize];
        w.ctl.input(w.now, &ia, &mangle(&mut rng, good));
        w.ctl.poll(w.now);
        while w.ctl.action().is_some() {}
        let good = &notices[rng.below(notices.len() as u64) as usize];
        c.input(w.now, &mangle(&mut rng, good));
        c.poll(w.now);
        while c.event().is_some() {}
    }
    // 存盘文件被改动：要么读不出来，要么仍是合法的状态
    let _ = Controller::load(w.root.clone(), "");
    for _ in 0..300 {
        let mut s = w.saved.clone().into_bytes();
        for _ in 0..1 + rng.below(3) {
            let i = rng.below(s.len() as u64) as usize;
            s[i] = b"0123456789-.:/\"[]{},eftrx"[rng.below(25) as usize];
        }
        if let Ok(mut c) = Controller::load(w.root.clone(), std::str::from_utf8(&s).unwrap()) {
            c.poll(w.now);
            c.doors(w.now);
        }
    }
}

/// 断开重连不能绕过限速。
#[test]
fn reconnecting_keeps_the_limit() {
    let mut w = World::new(settings());
    let code = w.code(0, false, true);
    let (a, b) = (w.join(&code, "a"), w.join(&code, "b"));
    w.step(5);
    w.seen(b);
    let to = w.id(b);
    for _ in 0..30 {
        w.dial(a);
        w.devs[a].c.connect(to);
        w.pump();
    }
    assert_eq!(w.seen(b).iter().filter(|e| matches!(e, Event::Peer(_))).count(), 1);
    assert!(!w.devs[a].up); // 用完限额后，连报到也不再受理
    w.step(20);
    assert!(w.dial(a) && w.devs[a].up);
    w.step(5);
    w.check();
}

/// 成员端只相信加入码所指的控制器，也只在适当的时候接受各种消息。
#[test]
fn client_checks_what_it_gets() {
    let mut w = World::new(settings());
    let code = w.code(0, false, true);
    let (a, b) = (w.join(&code, "a"), w.join(&code, "b"));
    w.step(5);
    let (ia, ib) = (w.id(a), w.id(b));
    let me = w.devs[a].me.clone();
    let mine: Vec<Notice> = w.log.iter().filter(|(to, _)| *to == ia).map(|(_, n)| n.clone()).collect();
    let events = |c: &mut Client| -> Vec<Event> { std::iter::from_fn(|| c.event()).filter(|e| !matches!(e, Event::Send(_) | Event::Save)).collect() };

    // 加入之前，除了答复以外都不理会
    let mut c = Client::new(ia, code.clone(), local("a"));
    c.connected(&[0; 32], true, &me);
    for n in mine.iter().filter(|n| !matches!(n, Notice::Welcome(_))) {
        c.input(w.now, &encode(n));
    }
    assert!(events(&mut c).is_empty() && !c.joined() && c.noks(w.now).is_empty() && c.map().version() == 0);
    // 欢迎消息里的公钥不属于加入码所指的网络
    let Some(Notice::Welcome(good)) = mine.iter().find(|n| matches!(n, Notice::Welcome(_))) else { panic!() };
    let fake = Welcome { dsa: Identity::generate().dsa_public().to_vec(), ..good.clone() };
    c.input(w.now, &encode(&Notice::Welcome(fake)));
    assert!(matches!(&events(&mut c)[..], [Event::Warning(_)]));
    // 欢迎之后只到了成员表的前半
    c.input(w.now, &encode(&Notice::Welcome(good.clone())));
    let full = mine.iter().find_map(|n| if let Notice::Map(u) = n { (u.base == 0).then(|| u.clone()) } else { None }).unwrap();
    c.input(w.now, &encode(&Notice::Map(Update { more: true, sig: vec![], ..full.clone() })));
    assert!(events(&mut c).is_empty() && !c.joined() && c.control_keys(w.now).len() == 1);
    c.input(w.now, &encode(&Notice::Map(Update { changed: vec![], ..full })));
    assert!(events(&mut c).contains(&Event::Joined) && c.joined() && c.control_keys(w.now).len() == 2);

    // 公钥与成员表里的散列不符；不是成员的端点
    let c = &mut w.devs[a].c;
    let kem = Identity::generate().kem_public().to_vec();
    for id in [ib, NodeId([9; 32])] {
        c.input(w.now, &encode(&Notice::Keys { keys: vec![PublicKey { id, kem: kem.clone() }] }));
    }
    c.input(w.now, &encode(&Notice::Peer(Peer { id: NodeId([9; 32]), online: true, reach: Reach::default(), relays: vec![] })));
    c.input(w.now, &encode(&Notice::Online { version: 1, bits: vec![] }));
    c.input(w.now, &encode(&Notice::Nok { keys: vec![] }));
    assert_eq!(events(c), []);
    assert!(c.map().get(&ib).unwrap().online && c.noks(w.now).len() == 1);
    // 核对连续失败几次之后，断开重来
    let bad = encode(&Notice::Map(Update { version: 1 << 40, base: 0, expires: 1 << 40, ..Default::default() }));
    (0..4).for_each(|_| c.input(w.now, &bad));
    assert!(matches!(&events(c)[..], [Event::Warning(_), Event::Close]));
}

fn offer(routes: &[&str], exit: bool) -> Offer {
    Offer { routes: routes.iter().map(|r| p(r)).collect(), exit: Exit { v4: exit, v6: exit }, ..Default::default() }
}
impl World {
    /// 改变第 i 台设备宣告的内容，等到全网一致。
    fn announce(&mut self, i: usize, offer: Offer) -> Member {
        self.devs[i].c.set_local(Local { offer, ..local("x") });
        self.pump();
        self.step(5);
        self.check();
        self.member(i)
    }
    fn member(&self, i: usize) -> Member {
        self.ctl.map().get(&self.id(i)).unwrap().clone()
    }
    /// 控制器从某次存盘重新启动，全部连接断开。
    fn restart(&mut self, from: &str) {
        self.ctl = Controller::load(self.root.clone(), from).unwrap();
        (0..self.devs.len()).for_each(|i| {
            self.devs[i].up = false;
            self.devs[i].c.disconnected();
        });
        self.pump();
    }
}

/// 管理员撤销过的，成员不能靠先收回再宣告、或拆成更小的网段，让自动批准规则重新批准。
#[test]
fn revoked_stays_revoked() {
    let auto = Auto { tag: None, routes: vec![p("10.0.0.0/8")], exit: true, relay: true, ..Default::default() };
    let mut w = World::new(Settings { auto: vec![auto], ..settings() });
    let code = w.code(0, false, true);
    let a = w.join(&code, "a");
    let all = |routes: &[&str]| Offer { relay: true, ..offer(routes, true) };
    let m = w.announce(a, all(&["10.1.0.0/16", "10.2.0.0/16"]));
    assert!(m.routes.len() == 2 && m.exit.any() && m.relay);
    let part = Grant { routes: vec![p("10.1.0.0/16")], exit: true, relay: true, ..Default::default() };
    w.ok(Command::Revoke { node: "a".into(), grant: part.clone() });
    w.announce(a, Offer::default());
    let sly = all(&["10.1.0.0/16", "10.1.0.0/17", "10.0.0.0/8", "10.2.0.0/16"]);
    let m = w.announce(a, sly.clone());
    assert_eq!((m.routes, m.exit, m.relay), (vec![p("10.2.0.0/16")], Exit::default(), false));
    // 重启之后也一样；管理员再次批准后恢复原状
    let saved = w.ctl.save();
    w.restart(&saved);
    assert!(w.dial(a));
    w.announce(a, Offer::default());
    let m = w.announce(a, sly.clone());
    assert_eq!((m.routes, m.exit), (vec![p("10.2.0.0/16")], Exit::default()));
    w.ok(Command::Grant { node: "a".into(), grant: part });
    let m = w.announce(a, sly);
    assert!(m.exit.any() && m.relay && m.routes == [p("10.1.0.0/16"), p("10.1.0.0/17"), p("10.2.0.0/16")]);
}

/// 成员在自动批准的范围内不停换网段，控制器的状态不能一直变大。
#[test]
fn grants_stay_bounded() {
    let auto = Auto { tag: None, routes: vec![p("10.0.0.0/8")], exit: false, relay: false, ..Default::default() };
    let mut w = World::new(Settings { auto: vec![auto], ..settings() });
    let code = w.code(0, false, true);
    let a = w.join(&code, "a");
    for i in 0..30u8 {
        let routes: Vec<String> = (0..64).map(|j| format!("10.{i}.{j}.0/24")).collect();
        let m = w.announce(a, offer(&routes.iter().map(|r| &r[..]).collect::<Vec<_>>(), false));
        assert_eq!(m.routes.len(), 64);
    }
    let Reply::Members { members } = w.run(Command::Members) else { panic!() };
    assert!(members[0].grant.routes.len() <= 256, "{}", members[0].grant.routes.len());
}

/// 把地址借给别的成员：双方都获准才生效，一个地址只给一台，先到先得；归还、收回、离开之后马上轮到别人。
#[test]
fn addresses_are_lent_to_one_at_a_time() {
    let mut w = World::new(settings());
    let code = w.code(0, false, true);
    let [r, a, b] = ["r", "a", "b"].map(|n| w.join(&code, n));
    let lend = |list: &[&str]| Offer { lend: list.iter().map(|x| p(x)).collect(), ..Default::default() };
    let loan = |ip: &str| Loan { ip: ip.parse().unwrap(), via: w.id(r) };
    let (one, two, other) = (loan("203.0.113.9"), loan("2001:db8::9"), loan("203.0.113.200"));
    let borrow = |list: &[Loan]| Offer { borrow: list.to_vec(), ..Default::default() };
    // 地址池、回环之类的不能借
    let m = w.announce(r, lend(&["203.0.113.8/30", "2001:db8::9", "100.64.0.0/24", "127.0.0.1"]));
    assert_eq!(m.lend, []);
    w.announce(a, borrow(&[one, two, other]));
    let Reply::Pending { offers, .. } = w.run(Command::Pending) else { panic!() };
    let got: HashMap<&str, (usize, usize)> = offers.iter().map(|o| (&o.name[..], (o.offer.lend.len(), o.offer.borrow.len()))).collect();
    assert_eq!(got, HashMap::from([("r", (2, 0)), ("a", (0, 3))]));
    // 只批准一方，不生效
    w.ok(Command::GrantIps { node: "r".into() });
    w.step(5);
    assert_eq!((w.member(r).lend.len(), w.member(a).loans.len()), (2, 0));
    w.ok(Command::GrantIps { node: "a".into() });
    w.step(5);
    w.check();
    assert_eq!(w.member(a).loans, [one, two]);
    // 别人也要，得等着；自己不能借自己的
    w.ok(Command::Grant { node: "b".into(), grant: Grant { ips: vec![p("203.0.113.0/24")], ..Default::default() } });
    assert_eq!(w.announce(b, borrow(&[one])).loans, []);
    assert_eq!(w.announce(r, Offer { borrow: vec![one], ..lend(&["203.0.113.8/30", "2001:db8::9"]) }).loans, []);
    // 重启、断线都不影响
    let saved = w.ctl.save();
    w.restart(&saved);
    assert!(w.dial(b) && w.dial(a) && w.dial(r));
    assert_eq!((w.member(a).loans, w.member(b).loans), (vec![one, two], vec![]));
    // 归还之后轮到下一个，反过来也一样
    assert_eq!(w.announce(a, borrow(&[two])).loans, [two]);
    assert_eq!(w.member(b).loans, [one]);
    assert_eq!(w.announce(a, borrow(&[one, two])).loans, [two]);
    // 撤销、收回、移出
    w.ok(Command::Revoke { node: "r".into(), grant: Grant { ips: vec![p("2001:db8::9")], ..Default::default() } });
    w.step(5);
    assert_eq!((w.member(a).loans, w.member(b).loans), (vec![], vec![one]));
    w.ok(Command::Kick { nodes: vec!["b".into()] });
    w.step(5);
    assert_eq!(w.member(a).loans, [one]);
    w.announce(r, Offer::default());
    assert_eq!(w.member(a).loans, []);
    w.announce(r, lend(&["203.0.113.9"]));
    assert_eq!(w.member(a).loans, [one]);
    w.ok(Command::Kick { nodes: vec!["r".into()] });
    w.step(5);
    assert_eq!(w.member(a).loans, []);
    w.check();
}

/// 成员手里有哪把 NOK 要存盘：重启后把它踢出，仍要换掉它知道的那把。
#[test]
fn kick_after_restart_rotates_nok() {
    let mut w = World::new(settings());
    let code = w.code(0, false, true);
    let (_a, b) = (w.join(&code, "a"), w.join(&code, "b"));
    w.step(5);
    for by_code in [false, true] {
        w.hang_up(b);
        w.ok(Command::Rotate);
        w.step(70);
        // 收到最新的 NOK，此后没有别的改动
        if by_code {
            let me = w.devs[b].me.clone();
            w.ctl.connected(w.now, me.id(), Via::Code(1), [3; 32], me.kem_public());
            w.devs[b].up = true;
            w.devs[b].c.connected(&[3; 32], true, &me);
            w.pump();
        } else {
            assert!(w.dial(b));
        }
        assert_eq!(w.devs[b].c.noks(w.now)[0], w.doors[0].1);
        w.step(5);
        let saved = w.saved.clone();
        w.restart(&saved);
    }
    let known = w.devs[b].c.noks(w.now)[0].clone();
    w.ok(Command::Kick { nodes: vec!["b".into()] });
    w.step(70);
    assert_ne!(w.doors[0].1, known);
}

/// 每次存盘都要重签成员表、写出全部状态。恶意成员反复改动，或者谎报版本号，都不能让控制器忙于此事。
#[test]
fn reports_cannot_cause_a_storm() {
    let hello = |version, cipher, routes: &[&str]| {
        let (offer, reach) = (offer(routes, false), Reach::default());
        Request::Hello(Hello { version, full: false, held: None, nok: 1, platform: "linux".into(), cipher, offer, reach })
    };
    let kinds: [&dyn Fn(u64) -> Request; 4] = [
        &|_| hello(u64::MAX, Cipher::Aes, &[]),
        &|i| hello(1, if i % 2 == 0 { Cipher::Aes } else { Cipher::ChaCha }, &[]),
        &|i| hello(1, Cipher::Aes, &[&format!("10.{}.0.0/16", i % 200)]),
        &|i| Request::Bridge { hosts: vec![([10, 0, 0, 1].into(), Mac([0, 0, 0, 0, 0, i as u8]))] },
    ];
    for (k, kind) in kinds.iter().enumerate() {
        let mut w = World::new(settings());
        let code = w.code(0, false, true);
        let (a, _b) = (w.join(&code, "a"), w.join(&code, "b"));
        w.step(5);
        let (id, mut up, mut saves) = (w.id(a), true, 0);
        for i in 0..200 {
            w.now += 1;
            if !up {
                w.ctl.connected(w.now, id, Via::Nok, [0; 32], w.devs[a].me.kem_public());
                w.ctl.input(w.now, &id, &encode(&hello(1, Cipher::Aes, &[])));
                up = true;
            }
            w.ctl.input(w.now, &id, &encode(&kind(i)));
            w.ctl.poll(w.now);
            while let Some(x) = w.ctl.action() {
                if x == Action::Save {
                    w.ctl.save();
                    saves += 1;
                }
                up &= x != Action::Close { id };
            }
        }
        assert!((3..=60).contains(&saves), "第 {k} 种：{saves}");
    }
}

/// 作废加入码时，正用它重连的成员还没来得及证明身份：断开即可，不能告诉它被拒绝，否则它会丢掉整个网络。
#[test]
fn dropping_a_code_spares_members() {
    let mut w = World::new(settings());
    let code = w.code(0, false, true);
    let a = w.join(&code, "a");
    w.step(3);
    // 已经入网的，连接不受影响
    let other = w.code(0, false, true);
    let b = w.join(&other, "b");
    w.ok(Command::DropCode { id: 2 });
    assert!(w.devs[b].up);
    w.hang_up(a);
    let me = w.devs[a].me.clone();
    w.ctl.connected(w.now, me.id(), Via::Code(1), [3; 32], me.kem_public());
    w.devs[a].c.connected(&[3; 32], true, &me); // 加入请求还在路上
    w.devs[a].up = true;
    w.ok(Command::DropCode { id: 1 });
    assert!(!w.devs[a].up && w.devs[a].c.joined());
    assert!(w.dial(a) && w.devs[a].c.joined());
}

/// 等待批准的设备换了一张加入码重连，原来那张作废时它也要得到答复，而不是永远等下去。
#[test]
fn dropping_the_first_of_two_codes() {
    let mut w = World::new(settings());
    let (one, two) = (w.code(0, false, false), w.code(0, false, false));
    let a = w.add(&one, "a");
    w.dial(a);
    let me = w.devs[a].me.clone();
    w.devs[a].c = Client::new(me.id(), two, local("a"));
    w.dial(a);
    w.seen(a);
    w.ok(Command::DropCode { id: 1 });
    let Reply::Pending { devices, .. } = w.run(Command::Pending) else { panic!() };
    assert_eq!(devices.is_empty(), !w.devs[a].up);
    assert!(!w.devs[a].up && matches!(&w.seen(a)[..], [Event::Denied(_)]));
}

/// 桥接登记不能预先占住某台设备将来的 MAC。
#[test]
fn bridge_cannot_reserve_a_mac() {
    let mut w = World::new(settings());
    let code = w.code(0, false, true);
    let a = w.join(&code, "a");
    let me = Identity::generate();
    let mac = derive_mac(&me.id(), 0);
    let bridge = vec![([192, 168, 1, 1].into(), mac)];
    w.devs[a].c.set_local(Local { offer: offer(&["192.168.1.0/24"], false), bridge, ..local("x") });
    w.pump();
    w.ok(Command::Grant { node: "a".into(), grant: Grant { bridge: true, routes: vec![p("192.168.1.0/24")], ..Default::default() } });
    w.step(3);
    assert_eq!(w.member(a).bridge.len(), 1);
    let b = w.add_with(me, &code, "b");
    assert!(w.dial(b));
    w.step(3);
    w.check();
    let owner = w.member(b).mac;
    assert!(w.member(a).bridge.iter().all(|h| h.1 != owner), "{owner}");
}

/// 设备给自己取一个与别人编号开头相同的名称，不能让管理员的命令落到它头上。
#[test]
fn names_cannot_pose_as_ids() {
    let mut w = World::new(settings());
    let (code, manual) = (w.code(0, false, true), w.code(0, false, false));
    let a = w.join(&code, "a");
    let short = w.id(a).to_string()[..10].to_string();
    w.join(&code, &short);
    w.fails(Command::Grant { node: short, grant: Grant { exit: true, ..Default::default() } }, "不止一个");
    let c = w.add(&manual, "c");
    w.dial(c);
    let short = w.id(c).to_string()[..10].to_string();
    let d = w.add(&manual, &short);
    w.dial(d);
    w.fails(Command::Approve { node: short.clone(), name: None }, "不止一");
    w.ok(Command::Approve { node: w.id(c).to_string()[..12].into(), name: None });
    assert!(w.devs[c].c.joined() && !w.devs[d].c.joined());
}

/// 加入时本机时钟不对：说明原因并断开，时钟改正后重连即可加入，不能挂在那里。
#[test]
fn join_with_wrong_clock() {
    let mut w = World::new(settings());
    let code = w.code(0, false, true);
    let me = Identity::generate();
    let mut c = Client::new(me.id(), code, local("a"));
    let mut go = |hs: [u8; 32], late: u64| {
        w.ctl.connected(w.now, me.id(), Via::Code(1), hs, me.kem_public());
        c.connected(&hs, true, &me);
        let mut seen = vec![];
        for _ in 0..5 {
            while let Some(e) = c.event() {
                match e {
                    Event::Send(d) => w.ctl.input(w.now, &me.id(), &d),
                    e => seen.push(e),
                }
            }
            while let Some(x) = w.ctl.action() {
                if let Action::Send { data, .. } = x {
                    c.input(w.now + late, &data);
                }
            }
        }
        seen
    };
    let seen = go([1; 32], 90 * DAY);
    assert!(seen.iter().any(|e| matches!(e, Event::Warning(s) if s.contains("时间"))) && seen.last() == Some(&Event::Close), "{seen:?}");
    assert!(go([2; 32], 0).contains(&Event::Joined));
}

/// 随机混合：改动、踢出、加入、宣告、断线、重复的数据、控制器重启、退回旧备份。最后所有人的表都与控制器一致。
#[test]
fn converges_after_restarts_and_rollbacks() {
    for seed in 0..12 {
        let auto = Auto { tag: None, routes: vec![p("10.0.0.0/8")], exit: true, relay: true, ..Default::default() };
        let mut w = World::new(Settings { auto: vec![auto], ..settings() });
        w.rng = Rng(100 + seed);
        let code = w.code(0, false, true);
        for i in 0..12 {
            w.add(&code, &format!("n{i}"));
        }
        let mut backups: Vec<String> = vec![w.saved.clone()];
        for round in 0..150 {
            w.cut = if w.rng.below(3) == 0 { 0.1 } else { 0.0 };
            let i = w.rng.below(12) as usize;
            let names = w.names();
            let node = if names.is_empty() { String::new() } else { names[w.rng.below(names.len() as u64) as usize].clone() };
            match w.rng.below(21) {
                0..=4 => {
                    if !w.devs[i].up {
                        w.dial(i);
                    }
                }
                5 => w.hang_up(i),
                6 => drop(w.run(Command::Rename { node, name: format!("r{round}") })),
                7 => drop(w.run(Command::SetTags { node, tags: vec![format!("t{round}")] })),
                8 => drop(w.run(Command::Kick { nodes: vec![node] })),
                9 | 10 => {
                    let r = format!("10.{}.0.0/16", w.rng.below(4));
                    let o = offer(&[&r], w.rng.below(2) == 0);
                    let bridge = vec![([10, w.rng.below(4) as u8, 0, 1].into(), Mac([0, 0, 0, 0, 0, i as u8]))];
                    w.devs[i].c.set_local(Local { offer: o, bridge, ..local("x") });
                    w.pump();
                }
                11 => {
                    // 控制器的数据重复到达
                    let id = w.id(i);
                    let last = w.log.iter().rev().find(|(to, n)| *to == id && matches!(n, Notice::Map(_))).map(|x| encode(&x.1));
                    if let (true, Some(d)) = (w.devs[i].up, last) {
                        w.devs[i].c.input(w.now, &d);
                        w.pump();
                    }
                }
                12 => {
                    let saved = w.saved.clone();
                    w.now += 1;
                    w.restart(&saved);
                }
                13 => {
                    w.now += 1;
                    let old = backups[w.rng.below(backups.len() as u64) as usize].clone();
                    w.restart(&old);
                }
                14 => backups.push(w.ctl.save()),
                15 => {
                    let grant = Grant { routes: vec![p("10.0.0.0/14")], exit: true, relay: true, bridge: true, ..Default::default() };
                    let revoke = w.rng.below(2) == 0;
                    drop(w.run(if revoke { Command::Revoke { node, grant } } else { Command::Grant { node, grant } }));
                }
                16 => {
                    let pool = [Some(p("100.64.0.0/10")), Some(p("10.1.0.0/16")), Some(p("192.168.7.0/28")), None][w.rng.below(4) as usize];
                    let s = Settings { pool, ..w.ctl.settings().clone() };
                    w.ok(Command::Configure { settings: s });
                }
                17 => {
                    let ip4 = [[100, 64, 1, 1], [10, 1, 1, 1], [192, 168, 7, 9]][w.rng.below(3) as usize].into();
                    drop(w.run(Command::SetIp { node, ip4 }));
                }
                18 => w.ok(Command::Rotate),
                19 => w.now -= w.rng.below(4), // 时钟往回调一点
                _ => {
                    // 成员端也从存盘重新启动
                    let d = &mut w.devs[i];
                    if !d.saved.is_empty() {
                        d.c = Client::load(d.me.id(), &d.saved, d.c.local().clone()).unwrap();
                        if std::mem::take(&mut d.up) {
                            let id = d.me.id();
                            w.ctl.disconnected(w.now, &id);
                        }
                    }
                }
            }
            if w.rng.below(3) > 0 {
                let n = w.rng.below(4);
                w.step(n);
            }
        }
        w.cut = 0.0;
        for _ in 0..3 {
            for i in 0..12 {
                if !w.devs[i].up {
                    w.dial(i);
                }
            }
            w.step(8);
        }
        w.check();
        assert!(w.devs.iter().filter(|d| d.c.joined()).count() == w.names().len(), "{seed}");
        assert!(w.devs.iter().all(|d| d.up), "{seed}");
    }
}

/// 存盘文件里任何一处的值被换掉：要么读不进来，要么还能照常工作，不能 panic，再存的盘也要读得回来。
#[test]
fn damaged_state_is_handled() {
    use serde_json::{Value, json};
    let auto = Auto { tag: None, routes: vec![p("10.0.0.0/8")], exit: true, relay: true, ..Default::default() };
    let mut w = World::new(Settings { auto: vec![auto], ..settings() });
    let (code, manual) = (w.code(0, false, true), w.code(60, true, false));
    let (a, b) = (w.join(&code, "a"), w.join(&code, "b"));
    let c = w.add(&manual, "c");
    w.dial(c);
    w.announce(a, offer(&["10.1.0.0/16"], true));
    w.ok(Command::Kick { nodes: vec!["b".into()] });
    w.step(3);
    fn paths(v: &Value, at: String, out: &mut Vec<String>) {
        match v {
            Value::Object(m) => m.iter().for_each(|(k, v)| paths(v, format!("{at}/{k}"), out)),
            Value::Array(l) => l.iter().enumerate().for_each(|(i, v)| paths(v, format!("{at}/{i}"), out)),
            _ => {}
        }
        out.push(at);
    }
    let values = [json!(0), json!(1), json!(u32::MAX), json!(u64::MAX), json!([]), json!(""), json!(null), json!(true), json!(false)];
    let state: Value = serde_json::from_str(&w.ctl.save()).unwrap();
    let mut all = vec![];
    paths(&state, String::new(), &mut all);
    let old = [a, b, c].map(|i| w.devs[i].me.clone());
    let new = Identity::generate();
    let (kem, dsa) = (new.kem_public(), new.dsa_public());
    let sig = new.sign(&join_digest(&[1; 32], kem, dsa));
    let join = Join { name: "d".into(), platform: "".into(), kem: kem.to_vec(), dsa: dsa.to_vec(), cipher: Cipher::Aes, sig };
    let mut loaded = 0;
    for (at, v) in all.iter().flat_map(|at| values.iter().map(move |v| (at, v))) {
        let mut s = state.clone();
        *s.pointer_mut(at).unwrap() = v.clone();
        let Ok(mut x) = Controller::load(w.root.clone(), &s.to_string()) else { continue };
        loaded += 1;
        let what = format!("{at} = {v}");
        println!("{what}"); // panic 时看得出是哪一处
        for me in &old {
            let id = me.id();
            x.connected(w.now, id, Via::Nok, [1; 32], me.kem_public());
            let l = local("x");
            let h = Hello {
                version: 1,
                full: false,
                held: None,
                nok: 0,
                platform: "".into(),
                cipher: Cipher::ChaCha,
                offer: offer(&["10.9.0.0/16"], true),
                reach: l.reach,
            };
            x.input(w.now, &id, &encode(&Request::Hello(h)));
            x.connected(w.now, id, Via::Code(1), [1; 32], me.kem_public());
        }
        x.connected(w.now, new.id(), Via::Code(1), [1; 32], kem);
        x.input(w.now, &new.id(), &encode(&Request::Join(join.clone())));
        for cmd in [
            Command::NewCode { minutes: 1, once: false, max: None, approve: false, tags: vec![], note: "".into() },
            Command::Approve { node: "c".into(), name: None },
            Command::Rotate,
            Command::Kick { nodes: vec!["a".into()] },
            Command::Members,
            Command::Pending,
            Command::Codes,
        ] {
            x.command(w.now, cmd);
        }
        assert!(x.poll(w.now) > w.now, "{what}");
        while x.action().is_some() {}
        assert!(!x.doors(w.now).is_empty());
        let saved = x.save();
        assert!(Controller::load(w.root.clone(), &saved).is_ok(), "{what}");
    }
    assert!(loaded > 50, "{loaded}");
    let mut s = state.clone();
    s["pending"][0]["id"] = json!(w.id(a).to_string());
    assert!(Controller::load(w.root.clone(), &s.to_string()).is_err()); // 批准它会与成员重复
    // 成员端同样
    let me = w.devs[a].me.clone();
    let state: Value = serde_json::from_str(&w.devs[a].c.save()).unwrap();
    let mut all = vec![];
    paths(&state, String::new(), &mut all);
    let full = w.log.iter().rev().find_map(|(_, n)| if let Notice::Map(u) = n { (u.base == 0).then(|| u.clone()) } else { None }).unwrap();
    let welcome = w.log.iter().find(|(_, n)| matches!(n, Notice::Welcome(_))).unwrap().1.clone();
    for (at, v) in all.iter().flat_map(|at| values.iter().map(move |v| (at, v))) {
        let mut s = state.clone();
        *s.pointer_mut(at).unwrap() = v.clone();
        let Ok(mut c) = Client::load(me.id(), &s.to_string(), local("a")) else { continue };
        println!("{at} = {v}");
        c.poll(w.now);
        assert!(!c.control_keys(w.now).is_empty());
        c.connected(&[0; 32], false, &me);
        for n in [&welcome, &Notice::Map(full.clone()), &Notice::Online { version: 1, bits: vec![255] }, &Notice::Removed { reason: "".into() }] {
            c.input(w.now, &encode(n));
        }
        while c.event().is_some() {}
        assert!(Client::load(me.id(), &c.save(), local("a")).is_ok(), "{at} = {v}");
    }
}

/// 被踢的设备换一个身份，就能用可重复使用的免批准加入码再进来：这拦不住，但要告诉管理员。
#[test]
fn kick_warns_about_open_codes() {
    let mut w = World::new(settings());
    let code = w.code(0, false, true); // 1 号；其余几张要批准、只能用一次或已过期
    w.code(0, false, false);
    w.code(0, true, true);
    w.code(1, false, true);
    let a = w.join(&code, "a");
    w.join(&code, "b");
    w.now += 300;
    let kick = |w: &mut World, node: &str| {
        let Reply::Done { message } = w.run(Command::Kick { nodes: vec![node.into()] }) else { panic!() };
        message
    };
    assert!(kick(&mut w, "a").contains("加入码 1 "));
    w.seen(a);
    let again = w.add(&code, "a");
    assert!(w.dial(again) && w.devs[again].c.joined());
    w.ok(Command::DropCode { id: 1 });
    assert!(!kick(&mut w, "b").contains("加入码"));
}

/// 本机时钟错了一段时间，其间收到过更新；改正之后不必重连也要跟上。
#[test]
fn clock_is_fixed_while_connected() {
    let mut w = World::new(settings());
    let code = w.code(0, false, true);
    let (a, b) = (w.join(&code, "a"), w.join(&code, "b"));
    w.step(5);
    let id = w.id(a);
    w.hang_up(a);
    let me = w.devs[a].me.clone();
    let mut c = Client::load(id, &w.devs[a].saved, local("a")).unwrap();
    w.ctl.connected(w.now, id, Via::Nok, [0; 32], me.kem_public());
    c.connected(&[0; 32], false, &me);
    for round in 0..6 {
        let late = if round < 4 { 90 * DAY } else { 0 };
        w.ctl.command(w.now, Command::Rename { node: w.id(b).to_string(), name: format!("r{round}") });
        for _ in 0..4 {
            w.now += 1;
            w.ctl.poll(w.now);
            while let Some(x) = w.ctl.action() {
                match x {
                    Action::Send { to, data } if to == id => c.input(w.now + late, &data),
                    Action::Save => drop(w.ctl.save()),
                    _ => {}
                }
            }
            while let Some(e) = c.event() {
                match e {
                    Event::Send(d) => w.ctl.input(w.now, &id, &d),
                    Event::Close => {
                        w.ctl.connected(w.now, id, Via::Nok, [0; 32], me.kem_public());
                        c.connected(&[0; 32], false, &me);
                    }
                    _ => {}
                }
            }
        }
    }
    assert_eq!(c.map().version(), w.ctl.map().version());
}

/// 编号是两把公钥的散列。拿别人的 KEM 公钥配上自己的签名公钥，编号和签名都对得上，但握手里证明的是另一把：
/// 若准许登记，就能把别人发给自己的握手转给那个人，使两端认错对方。
#[test]
fn borrowed_kem_key() {
    let mut w = World::new(settings());
    w.code(0, false, true);
    w.code(0, false, false);
    let (victim, thief) = (Identity::generate(), Identity::generate());
    let (kem, dsa) = (victim.kem_public(), thief.dsa_public());
    let id = NodeId::of(kem, dsa);
    let hs = [1; 32];
    let sig = thief.sign(&join_digest(&hs, kem, dsa));
    let join = Join { name: "x".into(), platform: "".into(), kem: kem.to_vec(), dsa: dsa.to_vec(), cipher: Cipher::Aes, sig };
    let mut go = |code, proven: &Identity| {
        w.ctl.connected(w.now, id, Via::Code(code), hs, proven.kem_public());
        w.ctl.input(w.now, &id, &encode(&Request::Join(join.clone())));
        let from = w.log.len();
        w.pump();
        (w.log[from..].iter().map(|x| x.1.clone()).collect::<Vec<_>>(), w.names().len())
    };
    let (said, members) = go(1, &thief);
    assert!(members == 0 && matches!(&said[..], [Notice::Denied { reason }] if reason.contains("核对失败")));
    // 已登记和等待批准的编号，公钥不符的连接直接断开，不给任何答复
    assert!(matches!(go(2, &victim), (n, 0) if n == [Notice::Pending]));
    assert_eq!(go(1, &thief), (vec![], 0));
    w.ok(Command::Approve { node: "x".into(), name: None });
    let from = w.log.len();
    w.ctl.connected(w.now, id, Via::Nok, hs, thief.kem_public());
    w.pump();
    assert_eq!(w.log.len(), from);
    w.ctl.connected(w.now, id, Via::Nok, hs, victim.kem_public());
    assert_eq!(w.ctl.action(), None);
}

/// 旧的 NOK 到期时也要通知一声：别处收包用的是它们的副本，不通知就会一直认旧的。
#[test]
fn expired_nok_is_reported() {
    let mut w = World::new(settings());
    let code = w.code(0, false, true);
    let a = w.join(&code, "a");
    w.ok(Command::Rotate);
    w.step(61);
    w.seen(a);
    assert_eq!(w.devs[a].c.noks(w.now).len(), 2);
    let next = w.devs[a].c.poll(w.now);
    w.now = next;
    w.tick();
    assert_eq!((w.devs[a].c.noks(next).len(), w.seen(a)), (1, vec![Event::Nok]));
    w.step(5);
    assert_eq!(w.seen(a), []);
}

/// 成员表过期之后又收到新的：就算记录都没有变，也要有事件，否则没有人把成员重新登记上。
#[test]
fn recovery_from_expiry_is_reported() {
    let mut w = World::new(Settings { rotate_days: 0, ..settings() });
    let code = w.code(0, false, true);
    let (_a, b) = (w.join(&code, "a"), w.join(&code, "b"));
    w.step(5);
    w.hang_up(b);
    for _ in 0..40 {
        w.now += DAY;
        w.tick();
    }
    assert!(w.seen(b).contains(&Event::Expired) && !w.devs[b].c.valid(w.now));
    assert!(w.dial(b));
    w.step(5);
    let seen = w.seen(b);
    assert!(w.devs[b].c.valid(w.now) && seen.contains(&Event::Net), "{seen:?}");
    // 本机时钟错了又改正，也一样
    let (now, c) = (w.now, &mut w.devs[b].c);
    for (at, want) in [(now + 60 * DAY, Event::Expired), (now, Event::Net)] {
        c.poll(at);
        assert_eq!(std::iter::from_fn(|| c.event()).collect::<Vec<_>>(), [want]);
    }
}

/// 控制器从旧备份恢复，成员只能凭加入码回来，而且要重新批准：它应当等着，批准后自动接上，而不是丢掉整个网络。
#[test]
fn waits_for_another_approval() {
    let mut w = World::new(settings());
    let (code, manual) = (w.code(0, false, true), w.code(0, false, false));
    let b = w.join(&code, "b");
    let backup = w.saved.clone();
    let a = w.add(&manual, "a");
    w.dial(a);
    w.ok(Command::Approve { node: "a".into(), name: None });
    w.step(3);
    w.ok(Command::Rotate);
    w.now += 2 * DAY;
    w.tick();
    w.restart(&backup);
    w.seen(a);
    assert!(w.dial(a));
    let (seen, ib) = (w.seen(a), w.id(b));
    assert!(matches!(&seen[..], [Event::Gone(x), Event::Nok, Event::Net, Event::Warning(_), Event::Pending] if *x == ib), "{seen:?}");
    assert!(!w.devs[a].c.joined() && w.devs[a].c.map().members().is_empty() && w.devs[a].c.noks(w.now).is_empty());
    w.ok(Command::Approve { node: "a".into(), name: None });
    assert!(w.devs[a].c.joined() && w.seen(a).contains(&Event::Joined));
    w.step(3);
    w.check();
}

/// 加入码有使用次数上限和入网限速，泄露之后不会很快塞满整个网络。
#[test]
fn codes_are_limited() {
    let mut w = World::new(settings());
    let new = |w: &mut World, max, approve| {
        let c = Command::NewCode { minutes: 0, once: false, max, approve, tags: vec![], note: "".into() };
        let Reply::Code { code } = w.run(c) else { panic!() };
        (code.code.parse::<JoinCode>().unwrap(), code.max)
    };
    let try_join = |w: &mut World, code: &JoinCode| {
        let i = w.add(code, "x");
        w.dial(i);
        match &w.seen(i)[..] {
            [Event::Pending] => String::new(),
            [Event::Denied(why) | Event::Later(why)] => why.clone(),
            _ if w.devs[i].c.joined() => String::new(),
            e => panic!("{e:?}"),
        }
    };
    let (three, max) = new(&mut w, Some(3), true);
    assert_eq!(max, 3);
    assert_eq!([0; 4].map(|_| try_join(&mut w, &three).contains("次数")), [false, false, false, true]);
    // 等待批准的也算一次
    let (two, _) = new(&mut w, Some(2), false);
    assert_eq!([0; 3].map(|_| try_join(&mut w, &two).contains("次数")), [false, false, true]);
    // 已经加入的，用同一张码回来不算
    assert!(w.dial(0) && w.devs[0].c.joined());
    // 不写就是有限的次数；旧版本存的盘没有这一项，仍是不限
    assert_eq!(new(&mut w, None, true).1, 50);
    let mut old: serde_json::Value = serde_json::from_str(&w.ctl.save()).unwrap();
    old["codes"].as_array_mut().unwrap().iter_mut().for_each(|c| drop(c.as_object_mut().unwrap().remove("max")));
    let Reply::Codes { codes } = Controller::load(w.root.clone(), &old.to_string()).unwrap().command(w.now, Command::Codes) else { panic!() };
    assert!(codes.iter().all(|c| c.max == 0 && c.usable));
    // 限速：接连 50 台，此后每 6 秒一台；各张码分开算
    let ((open, _), (other, _)) = (new(&mut w, Some(0), true), new(&mut w, Some(0), true));
    assert_eq!((0..60).filter(|_| try_join(&mut w, &open).is_empty()).count(), 50);
    assert!(try_join(&mut w, &open).contains("排队") && try_join(&mut w, &other).is_empty());
    w.step(6);
    assert_eq!([0; 2].map(|_| try_join(&mut w, &open).is_empty()), [true, false]);
    // 排队的没有丢掉加入码，过一会儿再来就行；写明了更多次数的，一次就能加入那么多台
    let last = w.devs.len() - 1;
    w.step(6);
    assert!(w.dial(last) && w.devs[last].c.joined());
    let (many, _) = new(&mut w, Some(120), true);
    assert_eq!((0..130).filter(|_| try_join(&mut w, &many).is_empty()).count(), 120);
}

/// 一张加入码的来客占不满所有的位置。
#[test]
fn guests_of_one_code_leave_room() {
    let mut w = World::new(settings());
    w.code(0, false, true);
    w.code(0, false, true);
    let kem = Identity::generate().kem_public().to_vec();
    let mut come = |n: u16, code| {
        let mut id = NodeId([0; 32]);
        id.0[..2].copy_from_slice(&n.to_be_bytes());
        w.ctl.connected(w.now, id, Via::Code(code), [0; 32], &kem);
        w.ctl.action().is_none() && w.ctl.guest(&id)
    };
    assert_eq!((0..300).filter(|n| come(*n, 1)).count(), 64);
    assert!(come(300, 2));
}

/// 状态写不进磁盘时：不接纳新成员，不自动轮换，已有的成员照常；哪些改动必须先落盘，要分得清。
#[test]
fn full_disk_spares_members() {
    let mut w = World::new(Settings { rotate_days: 1, ..settings() });
    let code = w.code(0, false, true);
    assert!(w.ctl.vital());
    w.ctl.saved(true);
    let (a, b) = (w.join(&code, "a"), w.join(&code, "b"));
    assert!(w.ctl.vital()); // 接纳了成员
    w.ctl.saved(true);
    w.step(5);
    w.announce(a, offer(&["10.1.0.0/16"], false));
    assert!(!w.ctl.vital()); // 成员自己会再报告
    w.ctl.saved(false);
    assert_eq!(w.ctl.action(), Some(Action::Save)); // 没有写成，还要再写
    let c = w.add(&code, "c");
    w.dial(c);
    assert!(matches!(&w.seen(c)[..], [Event::Later(_)]));
    let (nok, ib) = (w.ctl.noks().latest(), w.id(b));
    w.now += 3 * DAY;
    w.tick();
    assert_eq!(w.ctl.noks().latest(), nok);
    w.seen(a);
    assert!(w.devs[a].c.valid(w.now) && w.devs[a].c.connect(ib));
    w.pump();
    assert!(w.seen(a).iter().any(|e| matches!(e, Event::Peer(_))));
    w.ctl.saved(true);
    // 轮换要先落盘，新的 NOK 才能发出去；落不了就退回
    w.ctl.poll(w.now);
    assert!(w.ctl.vital() && w.ctl.action() == Some(Action::Save));
    w.tick();
    assert_eq!(w.ctl.noks().latest(), nok + 1);
    assert!(w.dial(c) && w.devs[c].c.joined());
    w.ctl.saved(true);
    w.run(Command::Members);
    assert!(!w.ctl.vital()); // 只是查看
    w.ok(Command::Kick { nodes: vec!["c".into()] });
    assert!(w.ctl.vital());
}

/// 成员手里的表比控制器的新，说明控制器的状态退回过，踢掉的人可能又回来了：要提醒管理员，一次就够。
#[test]
fn rollback_is_reported() {
    let mut w = World::new(settings());
    let code = w.code(0, false, true);
    let (a, b) = (w.join(&code, "a"), w.join(&code, "b"));
    w.step(5);
    let old = w.saved.clone();
    w.restart(&old);
    assert!(w.dial(a) && w.warned.is_empty());
    w.ok(Command::Kick { nodes: vec!["b".into()] });
    w.step(5);
    w.restart(&old);
    assert!(w.dial(a) && w.dial(a));
    assert!(matches!(&w.warned[..], [x] if x.starts_with("a ") && x.contains("退回")), "{:?}", w.warned);
    let _ = b;
}

/// 批准某成员宣告的全部网段：名称或编号有歧义时不能落到别人头上，也不顺带批准出口。
#[test]
fn grant_all_routes() {
    let mut w = World::new(settings());
    let code = w.code(0, false, true);
    let a = w.join(&code, "a");
    let short = w.id(a).to_string()[..10].to_string();
    let b = w.join(&code, &short);
    for (i, r) in [(a, "10.1.0.0/16"), (b, "10.2.0.0/16")] {
        w.announce(i, offer(&[r], true));
    }
    w.fails(Command::GrantRoutes { node: short }, "不止一个");
    w.fails(Command::GrantRoutes { node: "x".into() }, "没有找到");
    w.ok(Command::GrantRoutes { node: "a".into() });
    assert_eq!((w.member(a).routes, w.member(a).exit.any(), w.member(b).routes.len()), (vec![p("10.1.0.0/16")], false, 0));
    w.join(&code, "c");
    w.fails(Command::GrantRoutes { node: "c".into() }, "没有宣告");
}

// ---- 启用控制台之后 ----

/// 设备资料只在有控制台时报告：启用时、每次连上时、变了以后。
#[test]
fn info_is_reported_to_the_console() {
    let mut w = World::new(settings());
    let code = w.code(0, false, true);
    let [a, _] = ["a", "b"].map(|n| w.join(&code, n));
    w.step(5);
    assert!(w.dial(a) && w.infos.is_empty());
    let views: HashMap<_, _> = w.devs.iter().map(|d| (d.me.id(), View::open())).collect();
    w.views(&views);
    w.step(5);
    let mut told: Vec<String> = w.infos.drain(..).map(|(_, i)| i.os).collect();
    told.sort();
    assert_eq!(told, ["a", "b"]);
    w.ok(Command::Rename { node: "b".into(), name: "c".into() });
    w.step(5);
    assert!(w.infos.is_empty());
    let nics = vec![([10, 0, 0, 1].into(), 24, Mac([2; 6])); 99];
    w.devs[a].c.set_local(Local { info: Info { os: "长".repeat(999), nics, ..Default::default() }, ..local("a") });
    w.pump();
    let (id, info) = w.infos.pop().unwrap();
    assert_eq!((id, info.os.chars().count(), info.nics.len(), w.infos.len()), (w.id(a), 64, NICS, 0));
    assert!(w.dial(a));
    assert_eq!(w.infos, [(id, info)]);
}

/// 流量记录分成几条消息，每条都装得下最长的内容。
#[test]
fn flows_are_reported_in_parts() {
    let mut w = World::new(settings());
    let code = w.code(0, false, true);
    let a = w.join(&code, "a");
    let end = ("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap(), u16::MAX);
    let (max, sum) = (u64::MAX, (u64::MAX, u64::MAX));
    let f = Flow {
        id: max,
        peer: w.id(a),
        from: end,
        to: end,
        proto: 58,
        ours: true,
        since: max,
        until: max,
        start: true,
        end: true,
        drops: u32::MAX,
        rx: sum,
        tx: sum,
        name: "长".repeat(flow::NAME / 3),
    };
    assert!(w.devs[a].c.flows(&vec![f.clone(); FLOWS * 2 + 1], 7));
    w.pump();
    let got: Vec<_> = w.flows.iter().map(|x| (x.0, x.1.len(), x.2)).collect();
    assert_eq!(got, [(w.id(a), FLOWS, 7), (w.id(a), FLOWS, 0), (w.id(a), 1, 0)]);
    assert_eq!(w.flows[2].1[0], f);
    // 太频繁的丢掉，不影响别的请求。
    assert!(w.devs[a].c.flows(&vec![f; FLOWS * 100], 0));
    w.pump();
    assert!(w.flows.len() <= 21);
    w.step(5);
    w.check();
    w.hang_up(a);
    assert!(!w.devs[a].c.flows(&[], 0));
}

/// 有人看时设备才报指标；测速只认执行的那一端，双方都要允许。
#[test]
fn live_metrics_and_tests() {
    use wwg_control::live::{LinkState, Outcome, Phase, Reporter, Sample, Trial};
    let mut w = World::new(settings());
    let code = w.code(0, false, true);
    let [a, b, c] = ["a", "b", "c"].map(|n| w.join(&code, n));
    let [ia, ib, ic] = [a, b, c].map(|i| w.id(i));
    let mut views: HashMap<_, _> = w.devs.iter().map(|d| (d.me.id(), View::open())).collect();
    views.insert(ic, View { remote_test: false, ..View::open() });
    w.views(&views);
    w.step(5);
    w.seen(a);
    let state = |n| LinkState { up: true, inner_tx: n, ..Default::default() };
    let (mut r, mut old) = (Reporter::default(), Reporter::default());
    // 没有请它报的不收
    w.devs[a].c.links(old.report(1, vec![(ib, state(1))]));
    w.pump();
    assert!(w.live.is_empty());
    w.ctl.watch(w.now, &[ia, NodeId([7; 32])], 8);
    w.pump();
    assert_eq!(w.seen(a), [Event::Watch { secs: 8, full: true }]);
    w.devs[a].c.links(r.report(10, vec![(ib, state(1)), (ic, state(5))]));
    w.devs[a].c.links(r.report(20, vec![(ib, state(2)), (ic, state(5))]));
    w.pump();
    let want = |ms, n| Action::Links {
        id: ia,
        ms,
        links: {
            let mut l = vec![(ib, state(n)), (ic, state(5))];
            l.sort_by_key(|x| x.0);
            l
        },
    };
    assert_eq!(std::mem::take(&mut w.live), [want(10, 1), want(20, 2)]);
    w.step(20);
    w.devs[a].c.links(r.report(30, vec![]));
    w.pump();
    assert!(w.live.is_empty(), "已经没有人看了");

    let trial = |id: &str, to| Trial { id: id.into(), to, secs: 5, up: true, down: false };
    let refused = |w: &mut World, from: usize, to| {
        let id = w.id(from);
        w.ctl.test(w.now, &id, trial("n", to)).unwrap_err()
    };
    assert_eq!([refused(&mut w, a, ic), refused(&mut w, c, ia)], ["c 不允许从控制台测速"; 2]);
    assert_eq!(refused(&mut w, a, NodeId([7; 32])), "没有这个成员");
    w.devs[b].c.set_local(Local { info: Info { no_test: true, ..Default::default() }, ..local("b") });
    w.pump();
    assert_eq!(refused(&mut w, a, ib), "b 不允许从控制台测速");
    w.devs[b].c.set_local(local("b"));
    w.pump();
    w.ctl.test(w.now, &ia, trial("t", ib)).unwrap();
    w.pump();
    assert_eq!(w.seen(a), [Event::Test(trial("t", ib))]);
    let s = Sample { phase: Phase::Up, t: 250, mbps: Some(9.5), rtt_ms: None, loss: Some(0.0), residual: None };
    w.devs[b].c.sample("t", s.clone()); // 不是它在测
    w.devs[b].c.tested("t".into(), Err("x".into()));
    w.devs[a].c.sample("other", s.clone());
    w.devs[a].c.sample("t", s.clone());
    w.devs[a].c.tested("t".into(), Ok(Outcome { carriers: 2, ..Default::default() }));
    w.devs[a].c.tested("t".into(), Ok(Outcome::default()));
    w.pump();
    let done = Action::Tested { id: "t".into(), result: Ok(Outcome { carriers: 2, ..Default::default() }) };
    assert_eq!(std::mem::take(&mut w.live), [Action::Sample { id: "t".into(), sample: s }, done]);
    // 停下的，和中途断开的
    w.ctl.test(w.now, &ia, trial("u", ib)).unwrap();
    w.ctl.test_stop("u");
    w.pump();
    assert_eq!(w.seen(a)[1], Event::TestStop("u".into()));
    w.ctl.test(w.now, &ia, trial("v", ib)).unwrap();
    w.hang_up(a);
    w.pump();
    assert_eq!(w.live, [Action::Tested { id: "v".into(), result: Err("测速的设备与控制器断开了".into()) }]);
    assert_eq!(refused(&mut w, a, ib), "a 不在线");
    w.step(100);
}

/// 诊断资料：设备允许了才能要，要一段给一段，断开、太久没有交来都算失败。
#[test]
fn bundles_come_piece_by_piece() {
    use wwg_control::bundle::{Collect, Hide, MAX_BUNDLE, PIECE, Piece};
    let mut w = World::new(settings());
    let code = w.code(0, false, true);
    let [a, b] = ["a", "b"].map(|n| w.join(&code, n));
    let [ia, ib] = [a, b].map(|i| w.id(i));
    w.views(&[(ia, View::open()), (ib, View::open())].into());
    w.step(5);
    w.seen(a);
    let order = |id: &str| Collect { id: id.into(), minutes: 0, lines: 100, hide: Hide::Public };
    let ask = |w: &mut World, to: &NodeId, id: &str| {
        let r = w.ctl.collect(w.now, to, order(id));
        w.pump();
        r
    };
    assert_eq!(ask(&mut w, &ia, "x").unwrap_err(), "a 不允许远程任务");
    w.devs[a].c.set_local(Local { info: Info { jobs: true, ..Default::default() }, ..local("a") });
    w.pump();
    ask(&mut w, &ia, "j").unwrap();
    assert_eq!(w.seen(a), [Event::Collect(order("j"))]);
    assert_eq!(ask(&mut w, &ia, "k").unwrap_err(), "a 正在收集诊断资料");
    let piece = |id: &str, at: usize, data: Vec<u8>, last| Piece { id: id.into(), at: at as u64, data, last, error: None };
    // 不是它的、不是要的那一段，都不收。
    let full = vec![7; PIECE];
    w.devs[b].c.piece(piece("j", 0, full.clone(), true));
    w.devs[a].c.piece(piece("j", 5, full.clone(), true));
    w.devs[a].c.piece(piece("j", 0, full.clone(), false));
    w.pump();
    assert_eq!(w.seen(a), [Event::More { id: "j".into(), at: PIECE as u64 }]);
    w.devs[a].c.piece(piece("j", PIECE, vec![1, 2], true));
    w.devs[a].c.piece(piece("j", PIECE + 2, vec![3], true));
    w.pump();
    let got = |id: &str, at: usize, data: &[u8]| Action::Piece { id: id.into(), at: at as u64, data: data.into() };
    let over = |id: &str, r: Result<(), &str>| Action::Packed { id: id.into(), result: r.map_err(String::from) };
    assert_eq!(std::mem::take(&mut w.live), [got("j", 0, &full), got("j", PIECE, &[1, 2]), over("j", Ok(()))]);
    // 说明了原因的、空的、一直没有交来的、断开的。
    ask(&mut w, &ia, "k").unwrap();
    w.devs[a].c.piece(Piece { id: "k".into(), error: Some("不\n行".into()), ..Default::default() });
    w.pump();
    ask(&mut w, &ia, "l").unwrap();
    w.devs[a].c.piece(piece("l", 0, vec![], false));
    w.pump();
    ask(&mut w, &ia, "m").unwrap();
    w.step(100);
    ask(&mut w, &ia, "n").unwrap();
    w.seen(a);
    w.hang_up(a);
    w.pump();
    let late = "设备没有在预定时间内交来资料";
    assert_eq!(
        std::mem::take(&mut w.live),
        [("k", "不行"), ("l", "设备交来的资料不完整"), ("m", late), ("n", "设备与控制器断开了")].map(|(id, e)| over(id, Err(e)))
    );
    assert_eq!(ask(&mut w, &ia, "o").unwrap_err(), "a 不在线");
    assert_eq!(ask(&mut w, &ib, "o").unwrap_err(), "b 不允许远程任务");
    // 太大的，收到上限为止。
    w.devs[b].c.set_local(Local { info: Info { jobs: true, ..Default::default() }, ..local("b") });
    w.pump();
    ask(&mut w, &ib, "p").unwrap();
    let mut sent = 0;
    while w.live.iter().all(|a| matches!(a, Action::Piece { .. })) {
        w.devs[b].c.piece(piece("p", sent, full.clone(), false));
        w.pump();
        sent += PIECE;
    }
    assert_eq!((sent, w.live.last()), (MAX_BUNDLE + PIECE, Some(&over("p", Err("诊断资料太大")))));
    assert_eq!(w.seen(b).last(), Some(&Event::Enough("p".into())));
    w.live.clear();
    w.step(100);
}

use wwg_control::view::{Proto, Reach as Place, Rule, Target, Who};

fn rule(from: Who, port: u16) -> Rule {
    Rule { from, to: Target::Me, proto: Proto::Tcp, ports: vec![(port, port)], deny: false }
}
impl World {
    fn views(&mut self, views: &HashMap<NodeId, View>) {
        self.ctl.set_views(self.now, Some(views.clone()));
        self.pump();
    }
    /// 每台连着的设备，手里正好是自己看得见的成员和自己的视图；从盘上读回来也一样。
    fn check_views(&self, views: &HashMap<NodeId, View>) {
        let map = self.ctl.map();
        for d in self.devs.iter().filter(|d| d.up && d.c.joined()) {
            let (me, view) = (d.me.id(), views.get(&d.me.id()).cloned().unwrap_or_else(View::closed));
            let relay = |id: &NodeId| map.get(id).unwrap().relay;
            let sees = |id: &NodeId| *id == me || view.peers.has(id) || relay(id) || relay(&me);
            let want: Vec<Member> = map.members().iter().filter(|m| sees(&m.id)).cloned().collect();
            assert_eq!((d.c.map().version(), d.c.map().members()), (map.version(), &want[..]));
            assert_eq!(*d.c.view(), view.rename(|id| want.iter().any(|m| m.id == *id).then_some(*id)));
            let saved = Client::load(me, &d.c.save(), local("a")).unwrap();
            assert_eq!(saved.view(), d.c.view());
        }
    }
}

/// 看不见的成员，连它的存在都不知道；策略一改，双方立即断开。
#[test]
fn unseen_members_stay_unknown() {
    let mut w = World::new(settings());
    let code = w.code(0, false, true);
    let [a, b, c] = ["a", "b", "c"].map(|n| w.join(&code, n));
    let [ia, ib, ic] = [a, b, c].map(|i| w.id(i));
    w.step(5);
    w.check();
    assert!(w.devs.iter().all(|d| *d.c.view() == View::open()));
    let pair = |x, y, port| (x, View { peers: Who::Only(vec![y]), rules: vec![rule(Who::Only(vec![y]), port)], ..View::closed() });
    let mut views = HashMap::from([pair(ia, ib, 22), pair(ib, ia, 80)]);
    (0..3).for_each(|i| drop(w.seen(i)));
    w.views(&views);
    w.step(5);
    w.check_views(&views);
    let seen = w.seen(a);
    assert!(seen.contains(&Event::Gone(ic)) && seen.contains(&Event::View) && !seen.contains(&Event::Gone(ib)), "{seen:?}");
    assert!(w.seen(c).contains(&Event::Gone(ia)) && *w.devs[c].c.view() == View::closed());

    // 重新连上、别人改名、要连接、要公钥，都不会透露
    w.log.clear();
    assert!(w.dial(c));
    w.ok(Command::Rename { node: "b".into(), name: "secret".into() });
    w.devs[c].c.want_keys(&[ia]);
    w.devs[c].c.connect(ia);
    w.pump();
    w.step(5);
    w.check_views(&views);
    let told: Vec<String> = w.log.iter().filter(|x| x.0 == ic).map(|x| serde_json::to_string(&x.1).unwrap()).collect();
    let no_peer = |t: &&String| t.contains("no_peer");
    assert_eq!((told.iter().filter(no_peer).count(), told.iter().filter(|t| t.contains("secret") || t.contains(&ib.to_string())).count()), (2, 0));
    assert!(told.iter().filter(|t| !no_peer(t)).all(|t| !t.contains(&ia.to_string())), "{told:?}");
    // 看得见的照常
    w.devs[a].c.want_keys(&[ib]);
    w.devs[a].c.connect(ib);
    w.pump();
    let seen = w.seen(a);
    assert!(seen.iter().any(|e| matches!(e, Event::PublicKey(k) if k.id == ib)) && seen.iter().any(|e| matches!(e, Event::Peer(p) if p.id == ib)));

    // 只有规则变了：成员记录不必重发
    w.log.clear();
    views.get_mut(&ia).unwrap().rules[0].ports = vec![(1, 99)];
    w.views(&views);
    w.step(5);
    w.check_views(&views);
    let updates: Vec<_> = w.log.iter().filter_map(|(to, n)| if let Notice::Map(u) = n { Some((*to, u)) } else { None }).collect();
    assert!(updates.len() == 3 && updates.iter().all(|(to, u)| u.base != 0 && u.changed.is_empty() && (*to == ia) == u.sheet.as_ref().unwrap().view.is_some()));
    // 再交来一样的，什么都不必做
    w.log.clear();
    w.views(&views);
    w.step(5);
    assert!(w.log.is_empty());

    // 找过对方之后策略变了：对方再上线时，也不能让双方见面
    w.hang_up(b);
    w.devs[a].c.connect(ib);
    w.pump();
    w.views(&HashMap::new());
    w.step(1);
    w.log.clear();
    assert!(w.dial(b));
    assert!(!w.log.iter().any(|(_, n)| matches!(n, Notice::Peer(_))));

    // 停用控制台，又恢复全通
    w.ctl.set_views(w.now, None);
    w.step(5);
    w.check();
    assert!(w.devs.iter().all(|d| *d.c.view() == View::open()));
}

/// 借用地址的双方是单独批准的，没有策略也要互相看得见；中继看得见所有人。
#[test]
fn lenders_and_relays_are_always_seen() {
    let auto = Auto { ips: true, relay: true, ..Default::default() };
    let mut w = World::new(Settings { auto: vec![auto], ..settings() });
    let code = w.code(0, false, true);
    let [a, b, c, r] = ["a", "b", "c", "r"].map(|n| w.join(&code, n));
    let ip = "203.0.113.9".parse().unwrap();
    let via = w.id(a);
    w.announce(a, Offer { lend: vec![Prefix::host(ip)], ..Default::default() });
    w.views(&HashMap::new());
    w.step(5);
    let offer = |w: &mut World, i: usize, offer: Offer| {
        w.devs[i].c.set_local(Local { offer, ..local("x") });
        w.pump();
        w.step(5);
    };
    let sees = |w: &World, i: usize| {
        w.devs[i].c.map().members().iter().map(|m| m.name.clone()).collect::<std::collections::BTreeSet<_>>().into_iter().collect::<String>()
    };
    assert_eq!([a, b, c, r].map(|i| sees(&w, i)), ["a", "b", "c", "r"]);
    offer(&mut w, b, Offer { borrow: vec![Loan { ip, via }], ..Default::default() });
    offer(&mut w, r, Offer { relay: true, ..Default::default() });
    assert_eq!([a, b, c, r].map(|i| sees(&w, i)), ["abr", "abr", "cr", "abcr"]);
    offer(&mut w, b, Offer::default());
    assert_eq!([a, b, c, r].map(|i| sees(&w, i)), ["ar", "br", "cr", "abcr"]);
}

/// 控制器重启后先交来视图。每台设备只收到一条很短的更新；看不见的仍然看不见。
#[test]
fn views_survive_restart() {
    let mut w = World::new(settings());
    let codes = w.codes(120);
    w.disk = false;
    for i in 0..120 {
        w.join(&codes[i / 50], &format!("n{i}"));
    }
    let ids: Vec<NodeId> = (0..120).map(|i| w.id(i)).collect();
    let group = |i: usize| ids.iter().skip(i % 2).step_by(2).copied().collect::<Vec<_>>();
    let views: HashMap<_, _> =
        (0..120).map(|i| (ids[i], View { peers: Who::Only(group(i)), rules: vec![rule(Who::Only(group(i)), 22)], ..View::closed() })).collect();
    w.views(&views);
    w.step(10);
    w.check_views(&views);
    w.ctl = Controller::load(w.root.clone(), &w.ctl.save()).unwrap();
    w.ctl.set_views(w.now, Some(views.clone()));
    w.pump();
    (w.bytes, w.log) = (0, vec![]);
    for i in 0..120 {
        assert!(w.dial(i));
    }
    w.step(10);
    w.check_views(&views);
    assert!(w.log.iter().all(|(_, n)| !matches!(n, Notice::Map(u) if u.base == 0 || !u.changed.is_empty() || u.sheet.as_ref().unwrap().view.is_some())));
    assert!(w.bytes < 120 * 9000, "{}", w.bytes);
}

/// 随机改动、断线、重启，最后每台设备手里的都正好是它该有的。
#[test]
fn views_under_churn() {
    let mut w = World::new(settings());
    let codes = w.codes(60);
    w.disk = false;
    for i in 0..60 {
        w.join(&codes[i / 50], &format!("n{i}"));
    }
    w.cut = 0.05;
    let mut views = HashMap::new();
    let mut rng = Rng(11);
    let mut late = 60;
    for round in 0..120 {
        let ids: Vec<NodeId> = w.ctl.map().members().iter().map(|m| m.id).collect();
        let mut some = |n: u64| (0..rng.below(n)).map(|_| ids[rng.below(ids.len() as u64) as usize]).collect::<Vec<_>>();
        for id in some(12) {
            let who = |v: Vec<NodeId>| if v.len().is_multiple_of(2) { Who::Only(v) } else { Who::AllBut(v) };
            let place =
                Place { id: "x".into(), name: "引号\"".into(), to: Target::Internet, via: some(4).into_iter().map(|x| (x, 1)).collect(), keep: false };
            let v = View { peers: who(some(9)), rules: vec![rule(who(some(5)), round)], reach: vec![place], ..View::closed() };
            views.insert(id, v);
        }
        for id in some(3) {
            views.remove(&id);
        }
        let node = some(9).pop().unwrap_or(ids[0]).to_string();
        w.views(&views);
        match round % 8 {
            0 => drop(w.run(Command::Kick { nodes: vec![node] })),
            1 => {
                let i = w.add(&codes[1], &format!("n{late}"));
                w.dial(i);
                late += 1;
            }
            2 => drop(w.run(Command::Rename { node, name: format!("r{round}") })),
            3 => {
                let i = rng.below(60) as usize;
                let relay = !w.devs[i].c.local().offer.relay;
                w.devs[i].c.set_local(Local { offer: Offer { relay, ..Default::default() }, ..local("x") });
                w.pump();
                let node = w.id(i).to_string();
                w.run(Command::Grant { node, grant: Grant { relay: true, ..Default::default() } });
            }
            4 if round % 3 == 0 => {
                w.ctl = Controller::load(w.root.clone(), &w.ctl.save()).unwrap();
                w.ctl.set_views(w.now, Some(views.clone()));
                (0..w.devs.len()).for_each(|i| w.hang_up(i));
            }
            _ => {}
        }
        w.step(1 + round as u64 % 3);
        for i in 0..w.devs.len() {
            if !w.devs[i].up && rng.below(3) == 0 {
                w.dial(i);
            }
        }
    }
    w.cut = 0.0;
    for i in 0..w.devs.len() {
        if !w.devs[i].up {
            w.dial(i);
        }
    }
    w.step(10);
    w.check_views(&views);
    // 确实走到了：只补发变化的部分、有人不再看得见、有中继
    let updates = || w.log.iter().filter_map(|(_, n)| if let Notice::Map(u) = n { Some(u) } else { None });
    assert!(updates().filter(|u| u.base != 0 && !u.changed.is_empty() && !u.removed.is_empty()).count() > 50);
    assert!(w.ctl.map().members().iter().any(|m| m.relay));
    let bad = (0..w.devs.len()).flat_map(|i| w.seen(i)).filter(|e| matches!(e, Event::Warning(x) if !x.contains("移"))).collect::<Vec<_>>();
    assert!(bad.is_empty(), "{bad:?}");
}

/// 别人的一份、改过的视图、去掉视图当作全通，都通不过核对；看不懂的规则按谁也不通算。
#[test]
fn forged_views() {
    let mut w = World::new(settings());
    let code = w.code(0, false, true);
    let [a, b, _] = ["a", "b", "c"].map(|n| w.join(&code, n));
    let all: HashMap<_, _> = w.devs.iter().map(|d| (d.me.id(), View { rules: vec![rule(Who::AllBut(vec![]), 22)], ..View::open() })).collect();
    w.views(&all);
    w.step(5);
    w.check_views(&all);
    let before = w.devs[a].c.save();
    w.log.clear();
    let mut new = all.clone();
    new.get_mut(&w.id(a)).unwrap().rules[0].ports = vec![(80, 80)];
    w.views(&new);
    w.step(5);
    let sent = |w: &World, i: usize| w.log.iter().find_map(|(to, n)| if let Notice::Map(u) = n { (*to == w.id(i)).then(|| u.clone()) } else { None }).unwrap();
    let (mine, other) = (sent(&w, a), sent(&w, b));
    let me = w.devs[a].me.clone();
    let feed = |u: Update| {
        let mut c = Client::load(me.id(), &before, local("a")).unwrap();
        c.connected(&[0; 32], false, &me);
        c.input(w.now, &encode(&Notice::Map(u)));
        c.view().rules[0].ports[0].0
    };
    assert_eq!(feed(mine.clone()), 80);
    assert_eq!(feed(other), 22);
    let part = |view: Option<&str>| Some(Part { view: view.map(Into::into), ..mine.sheet.clone().unwrap() });
    for sheet in [None, part(None), part(Some("{}")), Some(Part { path: vec![], ..mine.sheet.clone().unwrap() })] {
        assert_eq!(feed(Update { sheet, ..mine.clone() }), 22);
    }
    // 盘上的也核对
    assert!(Client::load(me.id(), &before.replace("[22,22]", "[1,9999]"), local("a")).is_err());
    assert!(Client::load(w.id(b), &before, local("b")).is_err());
}
