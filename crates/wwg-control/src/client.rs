//! 成员端：加入网络，保存成员表和 NOK，把控制器的消息变成事件。
//! 控制器离线时继续用已有的成员表，直到有效期结束。
use crate::JoinCode;
use crate::bundle::{Collect, Piece};
use crate::codec::b64;
use crate::flow::{FLOWS, Flow};
use crate::live::{Links, Outcome, Sample, Trial, WATCH};
use crate::map::{Change, MAX_MEMBERS, Mac, Map, Member, Reject, private_pool};
use crate::msg::*;
use crate::noks::Noks;
use crate::proof::Proofs;
use crate::sheet;
use crate::view::View;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::net::IpAddr;
use wwg_base::Prefix;
use wwg_crypto::{Cipher, Identity, Key, NetworkId, NodeId, hash, kem, sign};

const FORMAT: u32 = 1;
/// 全量连续这么多次都不对，就不再要求，等下次连接。
const RETRIES: u32 = 3;
/// 视图的 JSON 最长这么多。
const MAX_VIEW: usize = 8 << 20;
/// 换地址池时，新的成员表和新的地址池先后到达。对不上的情况持续这么多秒才算有问题。
const SETTLE: u64 = 10;

/// 本机的情况，由程序提供，不存盘。列表过长时，多出的部分略去。
#[derive(Clone, Debug, PartialEq)]
pub struct Local {
    /// 希望使用的设备名，只在加入时有用。
    pub name: String,
    pub platform: String,
    /// 希望对方加密时使用的算法。
    pub cipher: Cipher,
    pub offer: Offer,
    pub reach: Reach,
    /// 桥接时物理侧设备的地址。
    pub bridge: Vec<(IpAddr, Mac)>,
    /// 只在启用了控制台时才报告。
    pub info: Info,
}
impl Local {
    /// 太长的消息控制器不收。
    fn trimmed(mut self) -> Local {
        (self.name, self.platform) = (clip(&self.name), clip(&self.platform));
        self.offer.routes.truncate(ROUTES);
        self.offer.lend.truncate(ROUTES);
        self.offer.borrow.truncate(LOANS);
        self.reach.at.truncate(ENDPOINTS);
        self.bridge.truncate(BRIDGE);
        self.info.trim();
        self
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Event {
    /// 状态有变，应当存盘。可以隔几秒合并着写：丢了最近的改动，下次连上时会补齐。
    Save,
    /// 写进通往控制器的可靠流。
    Send(Vec<u8>),
    /// 等待管理员批准。连接要保持，断了就重连。原来是成员的，之前会有各成员的 `Gone`，以及 `Nok` 和 `Net`。
    Pending,
    /// 不许加入。不要自动重试。
    Denied(String),
    /// 现在不能接纳，连接随即断开。过几十秒再来，不要丢掉加入码。
    Later(String),
    /// 已加入，成员表和本机地址都已就绪。之后的握手应改用 [`Client::noks`]。
    Joined,
    /// 已被移出网络：停用全部会话和地址。
    Removed(String),
    /// 可用的 NOK 变了，重新取 [`Client::noks`]。
    Nok,
    /// 网络设置变了，见 [`Client::net`]；或者成员表过期后又有效了，要重新登记全部成员。
    Net,
    /// 本机的视图变了，见 [`Client::view`]。
    View,
    /// 某成员新增，或记录（含在线与否）有变。
    Member(NodeId),
    /// 某成员已移除：立即删除与它的会话。
    Gone(NodeId),
    /// 对方的端点：连接它，并向这些端点打洞。
    Peer(Peer),
    /// 办不到：对方不是成员，或请求过于频繁。
    NoPeer {
        id: NodeId,
        reason: String,
    },
    /// 某成员的 KEM 公钥，已核对过散列。
    PublicKey(PublicKey),
    /// 有人在看：接下来的 secs 秒里每秒报一次各条线路，full 要求从头报起。见 [`Client::links`]。
    Watch {
        secs: u32,
        full: bool,
    },
    /// 与某个成员测速，用 [`Client::sample`]、[`Client::tested`] 答复。
    Test(Trial),
    TestStop(String),
    /// 收集诊断资料，用 [`Client::piece`] 交第一段；此后要一段交一段，直到不要了。
    Collect(Collect),
    More {
        id: String,
        at: u64,
    },
    Enough(String),
    /// 成员表过了有效期：不能再凭它与任何成员通信，直到重新连上控制器。
    Expired,
    /// 需要用户知道的问题。
    Warning(String),
    /// 断开与控制器的链路，稍后重新连接。
    Close,
}

#[derive(Serialize, Deserialize)]
struct State {
    format: u32,
    code: JoinCode,
    joined: bool,
    /// 控制器的 ML-DSA 公钥。
    #[serde(with = "b64")]
    dsa: Vec<u8>,
    map: Map,
    noks: Noks,
    net: Net,
}

pub struct Client {
    me: NodeId,
    st: State,
    local: Local,
    /// 与控制器连着时才有。
    conn: Option<Conn>,
    out: VecDeque<Event>,
    save: bool,
    /// 收到了欢迎消息，成员表还没到。
    welcomed: bool,
    /// 有效的 NOK 有没有变，见 [`Noks::stamp`]。
    stamp: (u32, usize),
    expired: bool,
    /// 去掉不该有的内容之后的成员表；没有这种内容时为空。
    tidy: Option<Map>,
    /// 见 [`Client::view`]。
    view: View,
    /// 何时为此提醒用户：0 为还没有定，u64::MAX 为已经提醒过。
    odd: Option<u64>,
    /// 没有采用的地址池，已经提醒过。
    refused: Option<Prefix>,
}
struct Conn {
    frames: Framer,
    /// 已经报告过本机情况，此后有变化就要告诉控制器。
    greeted: bool,
    /// 已经报告过设备资料。
    informed: bool,
    /// 尚未收完的成员表更新。
    parts: Option<Update>,
    /// 已要求全量，还没有收到。
    asked: bool,
    retries: u32,
}

impl Client {
    pub fn new(me: NodeId, code: JoinCode, local: Local) -> Client {
        let map = Map::new(code.net);
        let st = State { format: FORMAT, code, joined: false, dsa: vec![], map, noks: Noks::default(), net: Net::default() };
        let mut c = Client::with(me, st, local);
        c.save = true;
        c
    }
    fn with(me: NodeId, st: State, local: Local) -> Client {
        Client {
            me,
            st,
            local: local.trimmed(),
            conn: None,
            out: VecDeque::new(),
            save: false,
            welcomed: false,
            stamp: (0, 0),
            expired: false,
            tidy: None,
            view: View::open(),
            odd: None,
            refused: None,
        }
    }
    pub fn load(me: NodeId, text: &str, local: Local) -> Result<Client, String> {
        let mut st: State = serde_json::from_str(text).map_err(|e| format!("网络状态文件损坏：{e}"))?;
        if st.format != FORMAT {
            return Err(format!("网络状态文件的版本是 {}，本程序只支持 {FORMAT}", st.format));
        }
        if st.joined && !(controls(&st.dsa, st.code.net) && st.map.net() == st.code.net && st.map.verify(&st.dsa, &me) && st.noks.valid()) {
            return Err("网络状态文件损坏：成员表的签名不符".into());
        }
        if !st.joined {
            st.map = Map::new(st.code.net);
        } else if st.map.get(&me).is_none() {
            return Err("网络状态文件属于另一台设备，与本机身份不符".into());
        }
        st.map.apply_online(&[]);
        let mut c = Client::with(me, st, local);
        let net = std::mem::take(&mut c.st.net);
        c.set_net(net);
        c.view = c.read_view();
        Ok(c)
    }
    /// 存盘内容，含有密钥，只能写进权限为 0600 的文件。
    pub fn save(&self) -> String {
        serde_json::to_string(&self.st).expect("状态总能写成 JSON")
    }

    pub fn code(&self) -> &JoinCode {
        &self.st.code
    }
    pub fn joined(&self) -> bool {
        self.st.joined
    }
    /// 成员表。其中的地址都在地址池或本网络的 IPv6 网段内，名称都合法。
    pub fn map(&self) -> &Map {
        self.tidy.as_ref().unwrap_or(&self.st.map)
    }
    /// 控制台给本机算出的视图：谁能连它、能走哪些网段和出口、怎样解析域名。没有控制台时是 [`View::open`]。
    pub fn view(&self) -> &View {
        &self.view
    }
    /// 本机的成员记录，含分配到的地址。
    pub fn me(&self) -> Option<&Member> {
        self.map().get(&self.me)
    }
    /// 采用控制器给的网络设置。地址池不是私有网段时不用它，沿用原来的。
    fn set_net(&mut self, mut net: Net) {
        if let Some(p) = net.pool.filter(|p| !private_pool(p)) {
            net.pool = self.st.net.pool;
            if self.refused.replace(p) != Some(p) {
                self.out.push_back(Event::Warning(format!("控制器给的地址池 {p} 不是私有网段，没有采用")));
            }
        }
        self.st.net = net;
        self.review();
    }
    /// 成员表或地址池变了之后，重新挑出不该有的内容。
    fn review(&mut self) {
        self.tidy = self.st.map.vetted(self.st.net.pool);
        self.odd = self.tidy.is_some().then(|| self.odd.unwrap_or(0));
    }
    /// 读出成员表里带着的视图。读不懂就谁也不通，不能当作没有限制。
    fn read_view(&mut self) -> View {
        let Some(text) = self.st.map.view() else { return View::open() };
        let (ms, mut wrong) = (self.st.map.members(), false);
        let view = serde_json::from_str::<View<u32>>(text).map(|v| {
            v.rename(|i| {
                let m = ms.get(*i as usize);
                wrong |= m.is_none();
                m.map(|m| m.id)
            })
        });
        match view {
            Ok(v) if !wrong => v,
            _ => {
                self.out.push_back(Event::Warning("看不懂控制器给的访问规则，暂时与谁都不通；请把本程序升级到与控制器相同的版本".into()));
                View::closed()
            }
        }
    }
    pub fn net(&self) -> &Net {
        &self.st.net
    }
    /// 成员表是否还在有效期内。过期后不能再与成员建立或维持会话。
    pub fn valid(&self, now: u64) -> bool {
        self.st.joined && now < self.st.map.expires()
    }
    /// 现在有效的 NOK，用于发送的排在第一。加入之前为空。
    pub fn noks(&self, now: u64) -> Vec<Key> {
        if self.st.joined { self.st.noks.live(now) } else { vec![] }
    }
    /// 联系控制器时可用的密钥。逐个尝试：先用 NOK，都没有回音再用加入密钥（离线太久，NOK 已全部换过）。
    /// 第二项为真表示这是加入密钥，要原样传给 [`Client::connected`]。
    pub fn control_keys(&self, now: u64) -> Vec<(Key, bool)> {
        let noks = self.noks(now).into_iter().take(2).map(|k| (k, false));
        noks.chain([(self.st.code.key.clone(), true)]).collect()
    }

    /// 还有没有要处理的事件。
    pub fn busy(&self) -> bool {
        self.save || !self.out.is_empty()
    }
    /// 要处理的事件，取到空为止。
    pub fn event(&mut self) -> Option<Event> {
        if std::mem::take(&mut self.save) {
            return Some(Event::Save);
        }
        self.out.pop_front()
    }

    /// 与控制器建立了新的链路，可靠流从头开始；只换密钥、接续旧链路时不要调用。
    /// handshake 是握手散列；by_code 表示握手用的是加入密钥。
    pub fn connected(&mut self, handshake: &[u8; 32], by_code: bool, me: &Identity) {
        self.conn = Some(Conn { frames: Framer::new(MAX_NOTICE), greeted: false, informed: false, parts: None, asked: false, retries: 0 });
        self.welcomed = false;
        if by_code || !self.st.joined {
            let (kem, dsa) = (me.kem_public(), me.dsa_public());
            let sig = me.sign(&join_digest(handshake, kem, dsa));
            let (name, platform) = (self.local.name.clone(), self.local.platform.clone());
            self.request(&Request::Join(Join { name, platform, kem: kem.to_vec(), dsa: dsa.to_vec(), cipher: self.local.cipher, sig }));
        } else {
            self.hello(false);
        }
    }
    pub fn disconnected(&mut self) {
        self.conn = None;
        self.welcomed = false;
    }
    /// 收到控制器的可靠流上的数据。
    pub fn input(&mut self, now: u64, data: &[u8]) {
        if let Some(c) = &mut self.conn {
            c.frames.push(data);
        }
        while let Some(c) = &mut self.conn {
            match c.frames.pop::<Notice>() {
                Ok(None) => return,
                Ok(Some(None)) => {}
                Ok(Some(Some(n))) => self.notice(now, n),
                Err(TooLong) => {
                    self.out.extend([Event::Warning("控制器发来的数据不合格式".into()), Event::Close]);
                    self.disconnected();
                }
            }
        }
    }
    fn request(&mut self, r: &Request) {
        self.out.push_back(Event::Send(encode(r)));
    }
    fn greeted(&self) -> bool {
        self.conn.as_ref().is_some_and(|c| c.greeted)
    }
    fn hello(&mut self, full: bool) {
        let Some(c) = &mut self.conn else { return };
        c.greeted = true;
        let l = &self.local;
        let map = &self.st.map;
        let held = map.view().map(|v| Held { members: sheet::key_of(map.members().iter().map(|m| &m.id)), view: sheet::text_key(v) });
        let h = Hello {
            version: map.version(),
            full,
            held,
            nok: self.st.noks.latest(),
            platform: l.platform.clone(),
            cipher: l.cipher,
            offer: l.offer.clone(),
            reach: l.reach.clone(),
        };
        self.request(&Request::Hello(h));
        if !self.local.bridge.is_empty() || self.me().is_some_and(|m| !m.bridge.is_empty()) {
            self.request(&Request::Bridge { hosts: self.local.bridge.clone() });
        }
        self.inform();
    }
    /// 控制台要用设备资料；没有控制台时不发。
    fn inform(&mut self) {
        let Some(c) = &mut self.conn else { return };
        if c.greeted && !c.informed && self.st.map.view().is_some() {
            c.informed = true;
            self.request(&Request::Info(self.local.info.clone()));
        }
    }
    /// 本机的情况变了，连着控制器时只报告变化的部分。
    pub fn set_local(&mut self, new: Local) {
        let old = std::mem::replace(&mut self.local, new.trimmed());
        if !self.greeted() {
            return;
        }
        if old.info != self.local.info {
            self.conn.iter_mut().for_each(|c| c.informed = false);
            self.inform();
        }
        let l = &self.local;
        if (&old.platform, old.cipher, &old.offer) != (&l.platform, l.cipher, &l.offer) {
            return self.hello(false);
        }
        let reach = (old.reach != l.reach).then(|| Request::Endpoints(l.reach.clone()));
        let bridge = (old.bridge != l.bridge).then(|| Request::Bridge { hosts: l.bridge.clone() });
        for r in reach.iter().chain(&bridge) {
            self.request(r);
        }
    }
    pub fn local(&self) -> &Local {
        &self.local
    }
    /// 请控制器让双方互相打洞。结果是 `Peer` 或 `NoPeer`；没有连着控制器时返回 false，不会有结果。
    pub fn connect(&mut self, to: NodeId) -> bool {
        let up = self.greeted();
        if up {
            self.request(&Request::Connect { to });
        }
        up
    }
    /// 索取 KEM 公钥。每个编号的结果是 `PublicKey` 或 `NoPeer`；没有连着控制器时返回 false，不会有结果。
    pub fn want_keys(&mut self, ids: &[NodeId]) -> bool {
        let up = self.greeted();
        for ids in ids.chunks(KEYS).filter(|_| up) {
            self.request(&Request::Keys { ids: ids.to_vec() });
        }
        up
    }

    /// 上报流量记录；没有连着控制器时返回 false。
    pub fn flows(&mut self, all: &[Flow], lost: u64) -> bool {
        let up = self.greeted();
        for (i, some) in all.chunks(FLOWS).enumerate().filter(|_| up) {
            self.request(&Request::Flows { flows: some.to_vec(), lost: if i == 0 { lost } else { 0 } });
        }
        up
    }

    fn notice(&mut self, now: u64, n: Notice) {
        match n {
            Notice::Pending => {
                // 不能当作“已被移出”：那会丢掉整个网络，管理员批准之后就没有人来接收了
                let old: Vec<NodeId> = self.st.map.members().iter().map(|m| m.id).filter(|id| *id != self.me).collect();
                if self.leave() {
                    self.out.extend(old.into_iter().map(Event::Gone));
                    self.out.extend([Event::Nok, Event::Net, Event::Warning("已被移出网络，正在等待重新批准".into())]);
                }
                self.out.push_back(Event::Pending);
            }
            Notice::Denied { reason } => {
                if !self.forget(&reason) {
                    self.out.push_back(Event::Denied(reason));
                }
                self.disconnected();
            }
            Notice::Later { reason } => {
                self.out.push_back(Event::Later(reason));
                self.disconnected();
            }
            Notice::Removed { reason } => {
                self.forget(&reason);
                self.disconnected();
            }
            Notice::Welcome(w) => {
                let noks = Noks::adopt(now, w.noks);
                if !controls(&w.dsa, self.st.code.net) || !noks.valid() {
                    return self.out.push_back(Event::Warning("控制器的公钥与加入码不符".into()));
                }
                // 旧的成员表留着，等全量到了再比较哪些有变
                (self.st.dsa, self.st.noks) = (w.dsa, noks);
                self.set_net(w.net);
                self.welcomed = true;
            }
            _ if !self.st.joined && !self.welcomed => {} // 还不是成员，其余的都不该有
            Notice::Map(u) => self.update(now, u),
            Notice::Online { version, bits } => {
                if version == self.st.map.version() {
                    let changed = self.st.map.apply_online(&bits);
                    self.out.extend(changed.into_iter().map(Event::Member));
                    if self.tidy.is_some() {
                        self.review();
                    }
                }
            }
            Notice::Nok { keys } => {
                let noks = Noks::adopt(now, keys);
                if noks.valid() {
                    self.st.noks = noks;
                    self.save = true;
                    self.stamp = self.st.noks.stamp(now);
                    self.out.push_back(Event::Nok);
                }
            }
            Notice::Net(net) => {
                let old = self.st.net.clone();
                self.set_net(net);
                if self.st.net != old {
                    self.save = true;
                    self.out.push_back(Event::Net);
                }
            }
            Notice::Peer(p) => {
                if self.st.map.get(&p.id).is_some() {
                    self.out.push_back(Event::Peer(p));
                }
            }
            Notice::NoPeer { id, reason } => self.out.push_back(Event::NoPeer { id, reason }),
            Notice::Keys { keys } => {
                for k in keys {
                    if k.kem.len() == kem::PUBLIC && self.st.map.get(&k.id).is_some_and(|m| m.kem == hash(&[&k.kem])) {
                        self.out.push_back(Event::PublicKey(k));
                    }
                }
            }
            Notice::Watch { secs, full } => self.out.push_back(Event::Watch { secs: secs.min(WATCH), full }),
            Notice::Test(t) => match self.st.map.get(&t.to) {
                Some(_) if t.to != self.me && (1..=60).contains(&t.secs) => self.out.push_back(Event::Test(t)),
                _ => self.tested(t.id, Err("设备办不到".into())),
            },
            Notice::TestStop { id } => self.out.push_back(Event::TestStop(id)),
            Notice::Collect(c) => self.out.push_back(Event::Collect(c)),
            Notice::More { id, at } => self.out.push_back(Event::More { id, at }),
            Notice::Enough { id } => self.out.push_back(Event::Enough(id)),
            Notice::Unknown => {}
        }
    }
    /// 报告即时指标；没有连着控制器时不发，返回 false。
    pub fn links(&mut self, all: Vec<Links>) -> bool {
        let up = self.greeted();
        all.into_iter().filter(|_| up).for_each(|l| self.request(&Request::Links(l)));
        up
    }
    pub fn sample(&mut self, id: &str, sample: Sample) {
        if self.greeted() {
            self.request(&Request::Sample { id: id.into(), sample });
        }
    }
    pub fn tested(&mut self, id: String, r: Result<Outcome, String>) {
        if self.greeted() {
            let (outcome, error) = (r.as_ref().ok().cloned(), r.err());
            self.request(&Request::Tested { id, error, outcome });
        }
    }
    /// 出示证书；没有连着控制器时不发，返回 false。
    pub fn prove(&mut self, p: &Proofs) -> bool {
        let up = self.greeted();
        if up {
            self.request(&Request::Proofs(p.clone()));
        }
        up
    }
    pub fn piece(&mut self, p: Piece) {
        if self.greeted() {
            self.request(&Request::Piece(p));
        }
    }
    /// 不再是成员：丢掉成员表和 NOK。原本就不是成员时返回 false。
    fn leave(&mut self) -> bool {
        if !std::mem::take(&mut self.st.joined) {
            return false;
        }
        (self.st.map, self.st.noks, self.st.net) = (Map::new(self.st.code.net), Noks::default(), Net::default());
        self.view = View::open(); // 没有成员，也就没有谁能连上
        self.review();
        self.save = true;
        true
    }
    fn forget(&mut self, reason: &str) -> bool {
        let was = self.leave();
        if was {
            self.out.push_back(Event::Removed(reason.into()));
        }
        was
    }
    fn update(&mut self, now: u64, mut u: Update) {
        let Some(c) = &mut self.conn else { return };
        // 接在同一次更新已收到的部分后面；对不上就丢掉旧的，从这一条算起
        if let Some(mut p) = c.parts.take()
            && (p.version, p.base) == (u.version, u.base)
        {
            p.changed.append(&mut u.changed);
            p.removed.append(&mut u.removed);
            if let (Some(mut text), Some(part)) = (p.sheet.and_then(|s| s.view), &mut u.sheet) {
                text.push_str(part.view.as_deref().unwrap_or_default());
                part.view = Some(text);
            }
            u = Update { changed: p.changed, removed: p.removed, ..u };
        }
        let long = u.sheet.as_ref().and_then(|s| s.view.as_ref()).is_some_and(|v| v.len() > MAX_VIEW);
        if u.more && u.changed.len() <= MAX_MEMBERS && u.removed.len() <= MAX_MEMBERS && !long {
            c.parts = Some(u);
            return;
        }
        let (base, version) = (u.base, u.version);
        let done = if self.welcomed { self.st.map.replace(now, u, &self.st.dsa, &self.me) } else { self.st.map.apply(now, u, &self.st.dsa, &self.me) };
        match done {
            Ok(changes) => {
                self.save = true;
                (c.retries, c.asked) = (0, false);
                self.review();
                self.out.extend(changes.into_iter().map(|c| match c {
                    Change::Set(id) => Event::Member(id),
                    Change::Gone(id) => Event::Gone(id),
                }));
                let view = self.read_view();
                if view != self.view {
                    self.view = view;
                    self.out.push_back(Event::View);
                }
                self.inform();
                if std::mem::take(&mut self.welcomed) && self.me().is_some() {
                    self.st.joined = true;
                    self.stamp = self.st.noks.stamp(now);
                    self.out.extend([Event::Nok, Event::Net, Event::Joined]);
                    self.hello(false);
                }
            }
            Err(Reject::Expired) => {
                c.asked = false; // 这次白要了；时间改正之后，下一条接不上的增量会再要一次
                self.out.push_back(Event::Warning("成员表的有效期已过，请检查本机的日期和时间".into()));
                // 还没有加入成，不会再收到更新；断开重来，时间改正之后就能继续
                if self.welcomed {
                    self.out.push_back(Event::Close);
                    self.disconnected();
                }
            }
            // 重复的，或者已经要了全量，此时在途的增量接不上是正常的
            Err(Reject::Stale) if version == self.st.map.version() => c.asked &= base != 0,
            Err(_) if c.asked && base != 0 => {}
            Err(e) => {
                c.retries += 1;
                if c.retries <= RETRIES && !self.welcomed {
                    c.asked = true;
                    self.hello(true);
                } else {
                    self.out.extend([Event::Warning(format!("成员表核对失败（{e:?}）")), Event::Close]);
                    self.disconnected();
                }
            }
        }
    }

    /// 处理到期的事情，返回下次应当调用的时刻（Unix 秒）。每次收到数据之后也要调用；
    /// 系统时间可能被调整，所以最多等一小时就再调用一次。
    pub fn poll(&mut self, now: u64) -> u64 {
        if !self.st.joined {
            return u64::MAX;
        }
        let stamp = self.st.noks.stamp(now);
        if std::mem::replace(&mut self.stamp, stamp) != stamp {
            self.out.push_back(Event::Nok);
        }
        let expired = !self.valid(now);
        if std::mem::replace(&mut self.expired, expired) != expired {
            // 恢复有效时，各成员的记录可能都没有变，不会有别的事件
            self.out.push_back(if expired { Event::Expired } else { Event::Net });
        }
        match self.odd {
            Some(0) => self.odd = Some(now + SETTLE),
            Some(at) if at <= now => {
                self.odd = Some(u64::MAX);
                self.out.push_back(Event::Warning("成员表里有不属于本网络的地址，或者不合法的名称，已略去；控制器可能有问题".into()));
            }
            _ => {}
        }
        let end = (!expired).then(|| self.st.map.expires());
        self.st.noks.next(now).into_iter().chain(end).chain(self.odd).min().unwrap_or(u64::MAX)
    }
}

/// 公钥是否属于该网络的控制器。
fn controls(dsa: &[u8], net: NetworkId) -> bool {
    <&[u8; sign::PUBLIC]>::try_from(dsa).is_ok_and(|d| NetworkId::of(d) == net)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::map::{derive_ip6, derive_mac};
    use std::net::Ipv4Addr;

    const NOW: u64 = 1_800_000_000;

    /// 什么都敢签的控制器。
    struct Evil {
        root: Identity,
        map: Map,
        c: Client,
    }
    impl Evil {
        fn member(&self, n: u8, ip4: [u8; 4]) -> Member {
            let (id, net) = (NodeId([n; 32]), self.map.net());
            Member {
                id,
                name: format!("n{n}"),
                kem: [n; 32],
                ip4: Some(ip4.into()),
                ip6: derive_ip6(&net, &id, 0),
                mac: derive_mac(&id, 0),
                cipher: Cipher::Aes,
                routes: vec![],
                exit: Exit::default(),
                relay: false,
                bridge: vec![],
                lend: vec![],
                loans: vec![],
                tags: vec!["t".into()],
                online: false,
            }
        }
        fn new() -> Evil {
            let (root, me) = (Identity::generate(), Identity::generate());
            let net = NetworkId::of(root.dsa_public());
            let code = JoinCode { control: root.id(), net, key: Key::random(), expires: 0, addrs: vec![] };
            let local = Local {
                name: "a".into(),
                platform: "".into(),
                cipher: Cipher::Aes,
                offer: Offer::default(),
                reach: Reach::default(),
                bridge: vec![],
                info: Info::default(),
            };
            let mut c = Client::new(NodeId([1; 32]), code, local);
            c.connected(&[0; 32], true, &me);
            Evil { root, map: Map::new(net), c }
        }
        fn say(&mut self, n: Notice) {
            self.c.input(NOW, &encode(&n));
        }
        fn welcome(&mut self, pool: &str) {
            let noks = vec![NokInfo { id: 1, key: Key::random(), after: 0, left: None }];
            let dsa = self.root.dsa_public().to_vec();
            self.say(Notice::Welcome(Welcome { dsa, noks, net: net(pool) }));
        }
        /// 发出一份全量。
        fn give(&mut self, members: &[Member]) {
            for m in members {
                self.map.set(m.clone());
            }
            let root = &self.root;
            self.map.seal(self.map.version() + 1, NOW + 1000, |m| root.sign(m));
            let u = self.map.update(0, self.map.members().iter(), vec![]).remove(0);
            self.say(Notice::Map(u));
        }
        fn warnings(&mut self) -> Vec<String> {
            std::iter::from_fn(|| self.c.event()).filter_map(|e| if let Event::Warning(w) = e { Some(w) } else { None }).collect()
        }
        fn get(&self, n: u8) -> &Member {
            self.c.map().get(&NodeId([n; 32])).unwrap()
        }
    }
    fn net(pool: &str) -> Net {
        Net { pool: Some(pool.parse().unwrap()), ..Default::default() }
    }

    /// 控制器不能借地址池或成员地址，把公网流量引进隧道。
    #[test]
    fn public_addresses_are_ignored() {
        let mut w = Evil::new();
        w.welcome("1.0.0.0/8");
        assert!(w.c.net().pool.is_none() && matches!(&w.warnings()[..], [x] if x.contains("1.0.0.0/8")));
        w.welcome("10.0.0.0/8");
        let mut bad = w.member(3, [1, 1, 1, 1]);
        (bad.ip6, bad.name) = ("2606:4700:4700::1111".parse().unwrap(), "\u{1b}[2J好 x".into());
        let all = [w.member(1, [10, 0, 0, 1]), w.member(2, [10, 0, 0, 2]), bad.clone()];
        w.give(&all);
        assert!(w.c.joined() && w.c.map().version() == 1);
        assert_eq!((w.c.me().unwrap(), w.get(2)), (&all[0], &all[1])); // 正常的原样不动
        let m = w.get(3).clone();
        assert_eq!((m.ip4, m.ip6, &m.name[..]), (None, derive_ip6(&w.map.net(), &m.id, 0), "2j-x"));
        let t = w.c.map().lpm(vec![], |m, _| Some(m.id));
        assert!(t.lookup(Ipv4Addr::new(1, 1, 1, 1).into()).is_empty() && t.lookup(bad.ip6.into()).is_empty());
        // 只提醒一次
        for (at, times) in [(0, 0), (SETTLE, 1), (SETTLE + 1, 0)] {
            w.c.poll(NOW + at);
            assert_eq!(w.warnings().len(), times, "{at}");
        }
        // 在线情况照常更新；换一个公网的地址池，仍用原来的
        w.say(Notice::Online { version: 1, bits: vec![0b110] });
        assert!(w.get(2).online && w.get(3).online && w.get(3).ip4.is_none());
        w.say(Notice::Net(net("0.0.0.0/1")));
        assert_eq!((w.c.net().pool, w.warnings().len()), (net("10.0.0.0/8").pool, 1));
        w.say(Notice::Net(net("0.0.0.0/1")));
        assert!(w.warnings().is_empty());
        // 存盘的是签过名的原样，读回来还要再过一遍；旧版本存下的公网地址池也不用
        let c = Client::load(NodeId([1; 32]), &w.c.save(), w.c.local().clone()).unwrap();
        assert!(c.map().get(&bad.id).unwrap().ip4.is_none());
        let old = w.c.save().replace("10.0.0.0/8", "0.0.0.0/1");
        let mut c = Client::load(NodeId([1; 32]), &old, w.c.local().clone()).unwrap();
        assert!(c.net().pool.is_none() && matches!(c.event(), Some(Event::Warning(_))));
        // 改好了就恢复原状
        let good = w.member(3, [10, 0, 0, 3]);
        w.give(std::slice::from_ref(&good));
        assert!(w.c.tidy.is_none() && w.get(3).ip4 == good.ip4);
    }
    /// 换地址池时，新的成员表先到：不能当作出了问题。
    #[test]
    fn moving_to_another_pool() {
        let mut w = Evil::new();
        w.welcome("10.0.0.0/8");
        let (a, b) = (w.member(1, [10, 0, 0, 1]), w.member(2, [10, 0, 0, 2]));
        w.give(&[a, b]);
        w.c.poll(NOW);
        let (a, b) = (w.member(1, [192, 168, 0, 1]), w.member(2, [192, 168, 0, 2]));
        w.give(&[a.clone(), b.clone()]);
        assert_eq!(w.get(2).ip4, None);
        w.c.poll(NOW);
        w.say(Notice::Net(net("192.168.0.0/16")));
        assert_eq!((w.c.me(), w.get(2)), (Some(&a), &b));
        w.c.poll(NOW + SETTLE * 2);
        assert!(w.warnings().is_empty());
    }
}
