//! 控制器：批准成员、分配地址、签发成员表、轮换 NOK、交换端点。
//!
//! 用法：把连接、数据和管理命令喂进来，每次之后取完 [`Controller::action`]；
//! 到了 [`Controller::poll`] 返回的时刻再调用它。
use crate::JoinCode;
use crate::admin::{Auto, Grant, Settings, add};
use crate::bundle::{self, Collect, Jobs, MINUTES, Next};
use crate::flow::{FLOWS, Flow};
use crate::live::{LinkState, Live, Outcome, Sample, Trial};
use crate::map::{MAX_MEMBERS, Mac, Map, Member, derive_ip6, derive_mac, digest_root, net6};
use crate::msg::*;
use crate::noks::Noks;
use crate::proof::Proofs;
use crate::sheet::{Set, Sheets};
use crate::view::View;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use wwg_base::Prefix;
use wwg_crypto::{Cipher, Identity, Key, NodeId, hash, kem, sign};

/// 存盘格式的版本。
const FORMAT: u32 = 1;
const DAY: u64 = 86_400;
/// 成员表签名的有效期。控制器离线这么久之后，成员之间才停止互通。
const VALID: u64 = 30 * DAY;
/// 签名过了这么久就重签，因此在线的成员手里总有近 30 天的有效期。
const RENEW: u64 = DAY;
/// 同时连着、还没有提出加入的来客。
const GUESTS: usize = 256;
/// 来客连上之后，多少秒内必须提出加入。
const GUEST_TIME: u64 = 30;
const PENDING: usize = 100;
pub(crate) const CODES: usize = 256;
/// 同一张加入码的来客最多占这么多个位置：泄露了一张，不影响别的设备加入。
const SHARE: usize = GUESTS / 4;
/// 没有写明时，一张加入码可以用几次。
pub(crate) const USES: u32 = 50;
/// 每张加入码的入网限速：可以接连加入 USES 台（管理员写明了更多次数的，按写明的），此后每 JOIN_GAP 秒一台。
const JOIN_GAP: u64 = 6;
/// 加入码用完或过期之后再认这么久：欢迎消息可能在路上丢失，过期的来客也应当得到明确的答复。
const CODE_KEPT: u64 = 7 * DAY;
/// 记住这么多个已移除的成员；更早的，落后的客户端要取全量。
const GONE: usize = 1024;
const RELAYS: usize = 16;
pub(crate) const TAGS: usize = 16;
/// 每个成员的请求限额：攒满为 BURST，每秒恢复 RATE。
const BURST: u64 = 200;
const RATE: u64 = 10;
/// 请求引起存盘的，另外多扣这些：重签成员表、写出全部状态，比处理消息本身贵得多。
const CHANGE: u64 = 40;
/// 流量记录另外计：一次最多这么多条，每秒恢复几条。超出的丢掉，不影响别的请求。
const FLOWS_BURST: u64 = 20;
const FLOWS_RATE: u64 = 1;
/// 每个成员批准过的网段最多记这么多个。
pub(crate) const GRANTS: usize = 256;
/// 同一对节点之间，这么多秒内只通知对方一次。通知会让对方向请求者自报的地址打洞，不能任人反复触发。
const PAIR_GAP: u64 = 10;
/// 同一地址最多收这么多个端点：反射端口看到的、路由器映射的、TCP、TLS 各一个。
/// 端点是成员自己报的，核对不了归属，多了就能让别人的握手成倍地打向第三方。
const SAME_IP: usize = 4;
/// IPv6 换个后缀仍通向同一条线路，所以同一个 /64 合起来最多收这么多个；一台设备在里面有两三个地址。
const SAME_NET: usize = 8;
/// 还没有签进成员表的改动。
const DIRTY: u64 = u64::MAX;

/// 对方用哪把密钥敲的门。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Via {
    Nok,
    /// 加入码的编号。
    Code(u32),
}

#[derive(Clone, Debug, PartialEq)]
pub enum Action {
    /// 先存盘再做后面的动作：成员收到批准之后，控制器不能忘记它。
    Save,
    /// 可用的密钥变了，重新取 [`Controller::doors`]。
    Doors,
    /// 写进通往该节点的可靠流。写不进去（积压太多）就要断开它并调用 disconnected：丢掉任何一条，双方就不一致了。
    Send {
        to: NodeId,
        data: Arc<[u8]>,
    },
    /// 把已写入的数据发完，然后断开并删除会话。不必再调用 disconnected。
    Close {
        id: NodeId,
    },
    /// 某台设备报告的资料，交给控制台。
    Info {
        id: NodeId,
        info: Info,
    },
    /// 某台设备的流量记录。
    Flows {
        id: NodeId,
        flows: Vec<Flow>,
        lost: u64,
    },
    /// 设备报来的即时指标：它自己的时钟（毫秒），和有会话的全部线路。
    Links {
        id: NodeId,
        ms: u64,
        links: Vec<(NodeId, LinkState)>,
    },
    /// 测速的过程和结果，`id` 是哪一次。
    Sample {
        id: String,
        sample: Sample,
    },
    Tested {
        id: String,
        result: Result<Outcome, String>,
    },
    /// 诊断资料的一段，`id` 是哪一次；交完了，或者没有交成。
    Piece {
        id: String,
        at: u64,
        data: Vec<u8>,
    },
    Packed {
        id: String,
        result: Result<(), String>,
    },
    /// 有设备提出加入，要等管理员批准。
    Waiting {
        id: NodeId,
        name: String,
    },
    /// 设备出示的证书，交给控制台核对。
    Proofs {
        id: NodeId,
        proofs: Proofs,
    },
    /// 需要管理员知道的事，写进日志。
    Warn(String),
}

/// 控制器所在主机的情况，由程序每次启动时设置，不存盘。
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Site {
    /// 反射端口（UDP）。
    pub reflect: Vec<u16>,
    /// 控制器兼作中继时的端点。
    pub relay: Vec<Endpoint>,
}

/// 与成员表里的记录一一对应的内部资料，同样按 id 排序。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Node {
    pub id: NodeId,
    #[serde(with = "crate::codec::b64")]
    kem: Vec<u8>,
    pub platform: String,
    pub joined: u64,
    /// 加入时所用加入码的编号。
    #[serde(default)]
    pub code: u32,
    /// 最后一次在线，0 为从未。
    pub seen: u64,
    /// 记录在哪个版本里最后一次变化。
    rev: u64,
    /// 已发给它的最新 NOK。
    nok: u32,
    pub offer: Offer,
    pub grant: Grant,
    /// 管理员撤销过的：不再自动批准，只能由管理员重新批准。
    #[serde(default)]
    pub denied: Grant,
    /// 它登记的桥接设备，原样留着；获准的部分写在成员表里。
    pub bridge: Vec<(IpAddr, Mac)>,
    #[serde(skip)]
    pub reach: Reach,
    #[serde(skip)]
    limit: Limit,
}
/// 请求限额。属于成员而不是连接，否则断开重连就能绕过。
#[derive(Clone, Debug, Default)]
struct Limit {
    /// 截至 at 时已用掉的，随时间恢复。
    spent: u64,
    at: u64,
    /// 最近想要连接的节点。
    asked: Vec<(NodeId, u64)>,
}
impl Limit {
    /// 攒满为 burst，每秒恢复 rate；不够扣时返回 false。
    fn spend(&mut self, now: u64, cost: u64, burst: u64, rate: u64) -> bool {
        self.spent = self.spent.saturating_sub(now.saturating_sub(self.at).saturating_mul(rate));
        self.at = now;
        let ok = self.spent + cost <= burst;
        self.spent += if ok { cost } else { 0 };
        ok
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Pending {
    pub id: NodeId,
    #[serde(with = "crate::codec::b64")]
    kem: Vec<u8>,
    pub name: String,
    pub platform: String,
    cipher: Cipher,
    pub code: u32,
    pub tags: Vec<String>,
    pub since: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Code {
    pub id: u32,
    #[serde(with = "crate::codec::key")]
    pub key: Key,
    /// Unix 分钟，0 为不限。
    pub expires: u32,
    pub once: bool,
    /// 最多用几次，0 为不限。
    #[serde(default)]
    max: u32,
    pub approve: bool,
    pub tags: Vec<String>,
    pub note: String,
    /// 用过几次，最后一次的时刻。
    pub uses: u32,
    used: u64,
    #[serde(skip)]
    limit: Limit,
}
impl Code {
    pub fn new(id: u32, expires: u32, once: bool, max: u32, approve: bool, tags: Vec<String>, note: String) -> Code {
        Code { id, key: Key::random(), expires, once, max, approve, tags, note, uses: 0, used: 0, limit: Limit::default() }
    }
    /// 最多用几次，0 为不限。
    pub fn most(&self) -> u32 {
        if self.once { 1 } else { self.max }
    }
    fn spent(&self) -> bool {
        self.most() != 0 && self.uses >= self.most()
    }
    /// 从何时起不能再用来加入。
    fn ends(&self) -> u64 {
        let used = if self.spent() { self.used } else { u64::MAX };
        if self.expires == 0 { used } else { used.min(self.expires as u64 * 60) }
    }
    pub fn check(&self, now: u64) -> Result<(), &'static str> {
        if self.spent() {
            Err(if self.once { "这张加入码是一次性的，已经用过" } else { "这张加入码的可用次数已经用完" })
        } else if self.ends() <= now {
            Err("加入码已过期")
        } else {
            Ok(())
        }
    }
}

#[derive(Serialize, Deserialize)]
pub(crate) struct State {
    format: u32,
    pub map: Map,
    pub nodes: Vec<Node>,
    /// 已移除的成员和移除时的版本，旧的在前。
    gone: Vec<(NodeId, u64)>,
    /// 早于此版本的客户端要取全量。
    floor: u64,
    noks: Noks,
    pub codes: Vec<Code>,
    pub last_code: u32,
    pub pending: Vec<Pending>,
    pub settings: Settings,
    /// 从地址池的第几个地址开始找空位；循环着用，免得刚空出来的地址马上换了主人。
    cursor: u32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Stage {
    /// 还没有提出加入。
    Guest,
    /// 等待批准。
    Waiting,
    /// 是成员，还没有报告自己的情况。
    Member,
    Online,
}
struct Conn {
    via: Via,
    handshake: [u8; 32],
    /// 对方在握手中证明持有的 KEM 公钥的散列。
    kem: [u8; 32],
    since: u64,
    stage: Stage,
    frames: Framer,
    /// 已发给它的成员表、在线情况和网络设置各到哪一版。
    map: u64,
    online: u64,
    net: u64,
    /// 启用控制台时，它手里是哪一份。为空表示它的成员表是全员的，或者还什么都没有。
    had: Option<Had>,
    flows: Limit,
    /// 不许从控制台让它测速。
    no_test: bool,
    /// 允许让它收集诊断资料。
    jobs: bool,
}
struct Had {
    set: Arc<Set>,
    /// 视图的散列。
    view: [u8; 32],
    /// 最后一次告诉它的在线情况。
    online: Option<Vec<u8>>,
}

pub struct Controller {
    pub(crate) me: Arc<Identity>,
    pub(crate) st: State,
    conns: HashMap<NodeId, Conn>,
    site: Site,
    out: VecDeque<Action>,
    pub(crate) save: bool,
    pub(crate) doors: bool,
    /// 有改动还没有签名，以及最近一次改动的时刻。
    dirty: bool,
    now: u64,
    /// 在线情况和网络设置的版本，只在本次运行期间有意义。
    online: u64,
    net: u64,
    last_push: u64,
    /// 何时推送改动，0 为没有要推送的。
    push_at: u64,
    /// 正在使用的 NOK。
    current: u32,
    /// 见 [`Controller::vital`]。
    pub(crate) vital: bool,
    /// 状态写不进磁盘。
    stuck: bool,
    /// 已经提醒过状态可能退回过。
    warned: bool,
    /// 见 [`Controller::set_views`]。
    views: Option<HashMap<NodeId, View>>,
    /// 当前版本里每台设备的一份。
    sheets: Option<Sheets>,
    /// 视图换过，其后还没有签过新的版本。
    fresh: bool,
    live: Live,
    jobs: Jobs,
}

impl Controller {
    pub fn new(me: Arc<Identity>, now: u64, settings: Settings) -> Result<Controller, String> {
        settings.check()?;
        let map = Map::new(wwg_crypto::NetworkId::of(me.dsa_public()));
        let mut noks = Noks::default();
        noks.rotate(now);
        let st = State { format: FORMAT, map, nodes: vec![], gone: vec![], floor: 0, noks, codes: vec![], last_code: 0, pending: vec![], settings, cursor: 0 };
        let mut c = Controller::with(me, st);
        c.save = true;
        Ok(c)
    }
    fn with(me: Arc<Identity>, st: State) -> Controller {
        Controller {
            me,
            st,
            conns: HashMap::new(),
            site: Site::default(),
            out: VecDeque::new(),
            save: false,
            doors: true,
            dirty: false,
            now: 0,
            online: 1,
            net: 1,
            last_push: 0,
            push_at: 0,
            current: 0,
            vital: false,
            stuck: false,
            warned: false,
            views: None,
            sheets: None,
            fresh: false,
            live: Live::default(),
            jobs: Jobs::default(),
        }
    }
    /// 读入存盘的状态，逐项核对。
    pub fn load(me: Arc<Identity>, text: &str) -> Result<Controller, String> {
        #[derive(Deserialize)]
        struct Format {
            format: u32,
        }
        let bad = |e: serde_json::Error| format!("控制器状态文件损坏：{e}");
        let Format { format } = serde_json::from_str(text).map_err(bad)?;
        if format != FORMAT {
            return Err(format!("控制器状态文件的版本是 {format}，本程序只支持 {FORMAT}"));
        }
        let mut st: State = serde_json::from_str(text).map_err(bad)?;
        let wrong = |what: &str| Err(format!("控制器状态文件损坏：{what}"));
        if st.map.net() != wwg_crypto::NetworkId::of(me.dsa_public()) {
            return Err("控制器状态文件属于另一个网络，与本机身份不符".into());
        }
        if !(st.map.verify(me.dsa_public(), &me.id()) || st.map.version() == 0 && st.map.members().is_empty()) {
            return wrong("成员表的签名不符");
        }
        let ms = st.map.members();
        let paired = |(m, n): (&Member, &Node)| m.id == n.id && n.kem.len() == kem::PUBLIC && hash(&[&n.kem]) == m.kem;
        if ms.len() != st.nodes.len() || !ms.iter().zip(&st.nodes).all(paired) {
            return wrong("成员资料与成员表对不上");
        }
        fn unique<T: Eq + std::hash::Hash>(mut it: impl Iterator<Item = T>) -> bool {
            let mut seen = HashSet::new();
            it.all(|x| seen.insert(x))
        }
        if !(unique(ms.iter().map(|m| &m.name)) && unique(ms.iter().map(|m| m.mac)) && unique(ms.iter().flat_map(Member::addrs))) {
            return wrong("成员的名称或地址重复");
        }
        // 编号用到头的不会是真的；接着用会溢出或重复
        if st.last_code == u32::MAX
            || st.codes.iter().any(|c| c.id > st.last_code)
            || !unique(st.codes.iter().map(|c| c.id))
            || !unique(st.pending.iter().map(|p| p.id).chain(st.nodes.iter().map(|n| n.id)))
            || st.pending.iter().any(|p| p.kem.len() != kem::PUBLIC)
        {
            return wrong("加入码或等待批准的设备有误");
        }
        if !st.noks.valid() {
            return wrong("没有可用的 NOK");
        }
        st.settings.check()?;
        for id in ms.iter().map(|m| m.id).collect::<Vec<_>>() {
            st.map.set_online(&id, false);
        }
        let mut c = Controller::with(me, st);
        // 没有获准桥接的登记不再算数。这里没有当前时间，用上次签名的时刻；下次 poll 时会重签
        let bridges = |(m, n): &(&Member, &Node)| !m.bridge.is_empty() && !n.grant.bridge;
        for id in c.st.map.members().iter().zip(&c.st.nodes).filter(bridges).map(|x| x.0.id).collect::<Vec<_>>() {
            c.edit(c.st.map.expires().saturating_sub(VALID), &id, |_| {});
        }
        Ok(c)
    }
    /// 存盘内容，含有密钥，只能写进权限为 0600 的文件。
    pub fn save(&mut self) -> String {
        self.commit(self.now); // 没有签名的成员表，下次读不进来
        self.save = false;
        serde_json::to_string(&self.st).expect("状态总能写成 JSON")
    }
    /// 还没有存盘的改动里，有没有必须先落盘才能对外生效的：接纳成员、轮换 NOK、踢人和其他管理改动。
    /// 这时写不进去，就要丢掉现在的状态，从盘上的重新开始；否则重启之后，踢掉的成员又回来了，新成员却没有了。
    /// 其余的改动丢了，成员会重新报告。
    pub fn vital(&self) -> bool {
        self.vital
    }
    /// 存盘的结果。没有写进去时，在下次写成之前不接纳新成员，也不自动轮换 NOK；已有的成员照常答复。
    pub fn saved(&mut self, ok: bool) {
        (self.stuck, self.save) = (!ok, self.save || !ok);
        self.vital &= !ok;
    }
    /// 是不是还没有提出加入的来客。它接下来要做的就是加入，先看看磁盘能不能写。
    pub fn guest(&self, id: &NodeId) -> bool {
        self.conns.get(id).is_some_and(|c| c.stage == Stage::Guest)
    }

    /// 要做的动作，取到空为止。
    pub fn action(&mut self) -> Option<Action> {
        if std::mem::take(&mut self.save) {
            return Some(Action::Save);
        }
        if std::mem::take(&mut self.doors) {
            return Some(Action::Doors);
        }
        self.out.pop_front()
    }
    /// 接受握手时可用的全部密钥。第一把是现在用于发送的 NOK。
    /// 过期的 NOK 也在内：离线太久、错过了轮换的成员要靠它回来。
    pub fn doors(&self, now: u64) -> Vec<(Via, Key)> {
        let noks = self.st.noks.all(now).into_iter().map(|k| (Via::Nok, k));
        noks.chain(self.st.codes.iter().map(|c| (Via::Code(c.id), c.key.clone()))).collect()
    }
    pub fn noks(&self) -> &Noks {
        &self.st.noks
    }
    /// 成员或等待批准的设备的 KEM 公钥。
    pub fn kem(&self, id: &NodeId) -> Option<&[u8]> {
        let member = self.at(id).map(|i| &self.st.nodes[i].kem);
        member.or_else(|| self.st.pending.iter().find(|p| p.id == *id).map(|p| &p.kem)).map(|k| &k[..])
    }
    pub fn map(&self) -> &Map {
        &self.st.map
    }
    pub fn settings(&self) -> &Settings {
        &self.st.settings
    }
    pub fn set_site(&mut self, now: u64, site: Site) {
        if self.site != site {
            self.site = site;
            self.net_changed(now);
        }
    }

    /// 控制平面按策略算出的视图，每次整份替换。为空表示没有启用，成员之间全通；不在里面的成员按 [`View::closed`] 算。
    /// 只在内存里：读过盘以后，要在 `poll` 之前重新交来。
    /// 看得见谁由视图的 `peers` 决定；中继与所有成员、借用地址的双方，总是互相看得见。
    pub fn set_views(&mut self, now: u64, views: Option<HashMap<NodeId, View>>) {
        if self.views != views {
            (self.views, self.fresh) = (views, true);
            self.changed(now);
        }
    }
    /// 可以让 id 知道 other 的存在。改动要先 [`commit`](Self::commit)。
    fn sees(&self, id: &NodeId, other: &NodeId) -> bool {
        match &self.sheets {
            Some(s) => s.get(id).is_some_and(|s| s.set.has(other)),
            None => self.at(other).is_some(),
        }
    }

    // ---- 连接 ----

    /// 与某节点建立了新的链路，双方的可靠流都从头开始；同一节点原有的链路随即作废。只换密钥、接续旧链路时不要调用。
    /// handshake 是握手散列；kem 是对方在这次握手中证明持有的 KEM 公钥，不能换成从别处查到的：
    /// 冒用 NodeID，或者拿别人的 KEM 公钥来登记，都靠它发现。
    pub fn connected(&mut self, now: u64, id: NodeId, via: Via, handshake: [u8; 32], kem: &[u8]) {
        let member = self.at(&id).is_some();
        if let Some(old) = self.conns.remove(&id)
            && old.stage == Stage::Online
        {
            self.offline(now, &id);
        }
        if self.kem(&id).is_some_and(|k| k != kem) {
            self.out.push_back(Action::Close { id });
            return;
        }
        if via == Via::Nok && !member {
            self.send(&id, &Notice::Removed { reason: "本机已不在网络中".into() });
            self.out.push_back(Action::Close { id });
            return;
        }
        let guests = || self.conns.values().filter(|c| c.stage == Stage::Guest);
        if via != Via::Nok && (guests().count() >= GUESTS || guests().filter(|c| c.via == via).count() >= SHARE) {
            self.out.push_back(Action::Close { id });
            return;
        }
        let stage = if via == Via::Nok { Stage::Member } else { Stage::Guest };
        let frames = Framer::new(MAX_REQUEST);
        let conn = Conn {
            via,
            handshake,
            kem: hash(&[kem]),
            since: now,
            stage,
            frames,
            map: 0,
            online: 0,
            net: 0,
            had: None,
            flows: Limit::default(),
            no_test: false,
            jobs: false,
        };
        self.conns.insert(id, conn);
    }
    /// 与某节点的链路断了。
    pub fn disconnected(&mut self, now: u64, id: &NodeId) {
        if self.conns.remove(id).is_some_and(|c| c.stage == Stage::Online) {
            self.offline(now, id);
        }
    }
    fn offline(&mut self, now: u64, id: &NodeId) {
        for id in self.live.left(id) {
            self.out.push_back(Action::Tested { id, result: Err("测速的设备与控制器断开了".into()) });
        }
        if let Some(id) = self.jobs.left(id) {
            self.out.push_back(Action::Packed { id, result: Err("设备与控制器断开了".into()) });
        }
        let Some(i) = self.at(id) else { return };
        self.st.nodes[i].seen = now;
        self.st.map.set_online(id, false);
        self.online_changed(now, i);
    }
    /// 收到某节点的可靠流上的数据。
    pub fn input(&mut self, now: u64, id: &NodeId, data: &[u8]) {
        if let Some(c) = self.conns.get_mut(id) {
            c.frames.push(data);
        }
        while let Some(c) = self.conns.get_mut(id) {
            match c.frames.pop::<Request>() {
                Ok(None) => return,
                Ok(Some(None)) => {}
                Ok(Some(Some(r))) => self.request(now, id, r),
                Err(TooLong) => self.close(now, id),
            }
        }
    }
    pub(crate) fn close(&mut self, now: u64, id: &NodeId) {
        self.disconnected(now, id);
        self.out.push_back(Action::Close { id: *id });
    }
    /// 拒绝来客并断开；没有连着就不用做什么。
    pub(crate) fn deny(&mut self, now: u64, id: &NodeId, reason: &str) {
        if !self.conns.contains_key(id) {
            return;
        }
        self.send(id, &Notice::Denied { reason: reason.into() });
        self.close(now, id);
    }
    /// 现在不行，过一会儿也许就行：断开，让来客按自己的节奏再来。不能用 deny，对方会丢掉加入码不再尝试。
    fn later(&mut self, now: u64, id: &NodeId, reason: &str) {
        self.send(id, &Notice::Later { reason: reason.into() });
        self.close(now, id);
    }
    fn send(&mut self, id: &NodeId, m: &Notice) {
        self.out.push_back(Action::Send { to: *id, data: encode(m).into() });
    }
    fn no_peer(&mut self, to: &NodeId, id: NodeId, reason: &str) {
        self.send(to, &Notice::NoPeer { id, reason: reason.into() });
    }
    /// 扣除限额；不够时返回 false。
    fn spend(&mut self, now: u64, id: &NodeId, cost: u64) -> bool {
        let Some(i) = self.at(id) else { return true }; // 来客只能提出一次加入，不必计
        self.st.nodes[i].limit.spend(now, cost, BURST, RATE)
    }

    fn request(&mut self, now: u64, id: &NodeId, r: Request) {
        let r = match (r, self.conns.get_mut(id)) {
            (Request::Flows { mut flows, lost }, Some(c)) => {
                if c.stage == Stage::Online && c.flows.spend(now, 1, FLOWS_BURST, FLOWS_RATE) {
                    flows.truncate(FLOWS);
                    self.out.push_back(Action::Flows { id: *id, flows, lost });
                }
                return;
            }
            (r, _) => r,
        };
        let (stage, saved) = (self.conns[id].stage, !self.save);
        let cost = match &r {
            Request::Links(_) | Request::Sample { .. } | Request::Tested { .. } if self.live.wants(now, id) => 0,
            Request::Links(_) | Request::Sample { .. } | Request::Tested { .. } => 1,
            Request::Piece(p) if self.jobs.wants(id, p) => 0,
            Request::Piece(_) => 1,
            Request::Proofs(_) => 10,
            Request::Join(_) => 20,
            Request::Hello(_) => 10,
            Request::Bridge { .. } | Request::Info(_) => 5,
            Request::Endpoints(_) => 2,
            Request::Keys { ids } => ids.len().min(KEYS) as u64,
            Request::Connect { .. } | Request::Flows { .. } | Request::Unknown => 1,
        };
        if !self.spend(now, id, cost) {
            return match r {
                Request::Connect { to } => self.no_peer(id, to, "请求过于频繁"),
                Request::Keys { ids } => ids.into_iter().take(KEYS).for_each(|x| self.no_peer(id, x, "请求过于频繁")),
                // 其余的丢掉一条，双方的状态就不一致了；断开后对方会重新报告
                _ => self.close(now, id),
            };
        }
        match (r, stage) {
            (Request::Join(j), Stage::Guest) => self.join(now, id, j),
            (Request::Hello(h), Stage::Member | Stage::Online) => self.hello(now, id, h),
            (Request::Endpoints(r), Stage::Online) => self.reach(now, id, r),
            (Request::Bridge { mut hosts }, Stage::Online) => {
                hosts.truncate(BRIDGE);
                if let Some(i) = self.at(id) {
                    let new = self.st.nodes[i].bridge != hosts;
                    self.save |= new;
                    self.st.nodes[i].bridge = hosts;
                    self.edit(now, id, |_| {});
                    let (n, m) = (&self.st.nodes[i], &self.st.map.members()[i]);
                    let refused = n.bridge.len() - m.bridge.len();
                    if new && n.grant.bridge && refused != 0 {
                        let what = format!("{} 登记的桥接设备有 {refused} 个没有收下：不在它获准的网段内，或者地址、MAC 已属于别的成员", m.name);
                        self.out.push_back(Action::Warn(what));
                    }
                }
            }
            (Request::Connect { to }, Stage::Online) => self.connect(now, id, to),
            (Request::Keys { ids }, Stage::Online) => {
                self.commit(now);
                let mut keys = vec![];
                for id2 in ids.into_iter().take(KEYS) {
                    match self.at(&id2).filter(|_| self.sees(id, &id2)) {
                        Some(i) => keys.push(PublicKey { id: id2, kem: self.st.nodes[i].kem.clone() }),
                        None => self.no_peer(id, id2, "没有这个成员"),
                    }
                }
                self.send(id, &Notice::Keys { keys });
            }
            (Request::Info(mut info), Stage::Online) => {
                info.trim();
                let c = self.conns.get_mut(id).unwrap();
                (c.no_test, c.jobs) = (info.no_test, info.jobs);
                self.out.push_back(Action::Info { id: *id, info });
            }
            (Request::Links(r), Stage::Online) => {
                let ms = r.ms;
                if let Some(links) = self.live.links(id, r) {
                    self.out.push_back(Action::Links { id: *id, ms, links });
                }
            }
            (Request::Sample { id: test, sample }, Stage::Online) if self.live.runs(id, &test) => self.out.push_back(Action::Sample { id: test, sample }),
            (Request::Tested { id: test, error, outcome }, Stage::Online) if self.live.runs(id, &test) => {
                self.live.finish(&test);
                let result = outcome.ok_or_else(|| clean(&error.unwrap_or_else(|| "设备没有给出结果".into()), 200));
                self.out.push_back(Action::Tested { id: test, result });
            }
            (Request::Proofs(proofs), Stage::Online) => self.out.push_back(Action::Proofs { id: *id, proofs }),
            (Request::Piece(p), Stage::Online) if self.jobs.wants(id, &p) => self.piece(now, id, p),
            _ => {} // 不认识的消息，或还没轮到
        }
        if saved
            && self.save
            && let Some(i) = self.at(id)
        {
            self.st.nodes[i].limit.spent += CHANGE;
        }
    }

    // ---- 即时指标和测速 ----

    /// 请这些设备在接下来的 `secs` 秒里每秒报一次指标，见 [`Action::Links`]。有人在看时要不断续期。
    pub fn watch(&mut self, now: u64, ids: &[NodeId], secs: u32) {
        for id in ids {
            if self.conns.get(id).is_some_and(|c| c.stage == Stage::Online) {
                let n = self.live.watch(now, id, secs);
                self.send(id, &n);
            }
        }
    }
    /// 让 from 与 `t.to` 测速，结果见 [`Action::Sample`]、[`Action::Tested`]。
    pub fn test(&mut self, now: u64, from: &NodeId, t: Trial) -> Result<(), String> {
        self.commit(now);
        for id in [from, &t.to] {
            let name = self.at(id).map(|i| self.st.map.members()[i].name.clone()).ok_or("没有这个成员")?;
            let Some(c) = self.conns.get(id).filter(|c| c.stage == Stage::Online) else { return Err(format!("{name} 不在线")) };
            if c.no_test || self.views.as_ref().is_some_and(|v| v.get(id).is_none_or(|v| !v.remote_test)) {
                return Err(format!("{name} 不允许从控制台测速"));
            }
        }
        if !self.sees(from, &t.to) {
            return Err("策略不允许这两台设备相连".into());
        }
        self.send(from, &Notice::Test(t.clone()));
        self.live.start(now, *from, t);
        Ok(())
    }
    /// 停下一次测速，不再有它的结果。
    pub fn test_stop(&mut self, id: &str) {
        if let Some(from) = self.live.finish(id) {
            self.send(&from, &Notice::TestStop { id: id.into() });
        }
    }

    // ---- 诊断资料 ----

    /// 请一台设备收集，结果见 [`Action::Piece`]、[`Action::Packed`]。
    pub fn collect(&mut self, now: u64, to: &NodeId, c: Collect) -> Result<(), String> {
        let name = self.at(to).map(|i| self.st.map.members()[i].name.clone()).ok_or("没有这个成员")?;
        match self.conns.get(to).filter(|c| c.stage == Stage::Online) {
            None => return Err(format!("{name} 不在线")),
            Some(x) if !x.jobs => return Err(format!("{name} 不允许远程任务")),
            Some(_) if self.jobs.busy(to) => return Err(format!("{name} 正在收集诊断资料")),
            Some(_) => {}
        }
        let c = Collect { minutes: c.minutes.min(MINUTES), ..c };
        self.jobs.start(now, *to, &c);
        self.send(to, &Notice::Collect(c));
        Ok(())
    }
    fn piece(&mut self, now: u64, from: &NodeId, p: bundle::Piece) {
        let next = self.jobs.take(now, &p);
        let bundle::Piece { id, at, data, .. } = p;
        if let Next::Failed(e) = next {
            self.send(from, &Notice::Enough { id: id.clone() });
            return self.out.push_back(Action::Packed { id, result: Err(e) });
        }
        self.out.push_back(Action::Piece { id: id.clone(), at, data });
        match next {
            Next::More(n) => self.send(from, &n),
            _ => self.out.push_back(Action::Packed { id, result: Ok(()) }),
        }
    }

    // ---- 加入 ----

    fn join(&mut self, now: u64, id: &NodeId, j: Join) {
        let Conn { via: Via::Code(code), handshake, kem, .. } = self.conns[id] else { return };
        // 握手证明了 KEM 私钥，签名证明了 DSA 私钥，两把公钥合起来必须就是这个编号
        let signed = match (j.kem[..].try_into(), j.dsa[..].try_into()) {
            (Ok(k), Ok(d)) => NodeId::of(k, d) == *id && sign::verify(d, &join_digest(&handshake, k, d), &j.sig),
            _ => false,
        };
        if !signed || hash(&[&j.kem]) != kem {
            return self.deny(now, id, "身份核对失败：公钥与编号不符，或签名不正确");
        }
        // 已是成员：上次的欢迎消息丢了，或者离线太久、NOK 全过期了
        if self.at(id).is_some() {
            return self.welcome(now, id);
        }
        if !self.st.pending.iter().any(|p| p.id == *id) {
            let Some(c) = self.st.codes.iter_mut().find(|c| c.id == code) else {
                return self.deny(now, id, "加入码已作废");
            };
            if let Err(reason) = c.check(now) {
                return self.deny(now, id, reason);
            }
            if self.stuck {
                return self.later(now, id, "控制器暂时不能接纳新设备");
            }
            if !c.limit.spend(now, JOIN_GAP, USES.max(c.most()) as u64 * JOIN_GAP, 1) {
                return self.later(now, id, "同时用这张加入码加入的设备太多，正在排队");
            }
            // 被移出的设备要重新批准，否则它拿着旧的加入码又会自动回来
            let approve = c.approve && !self.st.gone.iter().any(|g| g.0 == *id);
            let p = Pending {
                id: *id,
                kem: j.kem,
                name: tidy_name(&j.name),
                platform: clip(&j.platform),
                cipher: j.cipher,
                code,
                tags: c.tags.clone(),
                since: now,
            };
            if approve {
                if let Err(reason) = self.admit(now, p) {
                    return self.deny(now, id, &reason);
                }
            } else if self.st.pending.len() < PENDING {
                self.out.push_back(Action::Waiting { id: *id, name: p.name.clone() });
                self.st.pending.push(p);
            } else {
                return self.later(now, id, "等待批准的设备太多");
            }
            for c in self.st.codes.iter_mut().filter(|c| c.id == code) {
                (c.uses, c.used) = (c.uses.saturating_add(1), now);
            }
            (self.save, self.vital) = (true, true);
            if approve {
                return self.welcome(now, id);
            }
        }
        self.conns.get_mut(id).unwrap().stage = Stage::Waiting;
        self.send(id, &Notice::Pending);
    }
    /// 把控制器自己登记成成员：双端直连时，监听端既是控制器，也是网络的一员。已经是成员时什么也不做。
    /// 它随后以 [`Via::Code`]`(0)` 连上并提出加入，就会收到欢迎消息。
    pub fn enroll(&mut self, now: u64, name: &str, platform: &str, cipher: Cipher) -> Result<(), String> {
        let id = self.me.id();
        if self.at(&id).is_some() {
            return Ok(());
        }
        let kem = self.me.kem_public().to_vec();
        self.admit(now, Pending { id, kem, name: tidy_name(name), platform: clip(platform), cipher, code: 0, tags: vec![], since: now })?;
        (self.save, self.vital) = (true, true);
        Ok(())
    }
    /// 批准：分配名称和地址，写进成员表。
    pub(crate) fn admit(&mut self, now: u64, p: Pending) -> Result<(), String> {
        if self.st.map.members().len() >= MAX_MEMBERS {
            return Err(format!("成员数已达上限 {MAX_MEMBERS}"));
        }
        let ip4 = match self.st.settings.pool {
            Some(pool) => Some(allocate(&pool, &self.used(), &mut self.st.cursor).ok_or("地址池已用完，请管理员扩大地址池")?),
            None => None,
        };
        // 桥接登记过的 MAC 也算：否则别人可以预先占住这台设备的 MAC，把发给它的帧引走
        let taken = |mac, ip6| self.st.map.members().iter().any(|m| m.mac == mac || m.ip6 == ip6 || m.bridge.iter().any(|h| h.1 == mac));
        let net = self.st.map.net();
        let mut salted = (0..).map(|salt| (derive_mac(&p.id, salt), derive_ip6(&net, &p.id, salt)));
        let (mac, ip6) = salted.find(|(mac, ip6)| !taken(*mac, *ip6)).expect("总有不冲突的");
        let name = self.unique_name(&p.name);
        let m = Member {
            id: p.id,
            name,
            kem: hash(&[&p.kem]),
            ip4,
            ip6,
            mac,
            cipher: p.cipher,
            routes: vec![],
            exit: Exit::default(),
            relay: false,
            bridge: vec![],
            lend: vec![],
            loans: vec![],
            tags: p.tags,
            online: false,
        };
        let n = Node {
            id: p.id,
            kem: p.kem,
            platform: p.platform,
            joined: now,
            code: p.code,
            seen: 0,
            rev: DIRTY,
            nok: 0,
            offer: Offer::default(),
            grant: Grant::default(),
            denied: Grant::default(),
            bridge: vec![],
            reach: Reach::default(),
            limit: Limit::default(),
        };
        let i = self.st.nodes.binary_search_by(|n| n.id.cmp(&m.id)).unwrap_err();
        self.st.nodes.insert(i, n);
        self.st.gone.retain(|g| g.0 != m.id);
        self.st.map.set(m);
        self.changed(now);
        Ok(())
    }
    /// 等待批准的设备已写进成员表。它若正连着就立即告知；还没有证明身份的连接不算，等它提出加入时再答复。
    pub(crate) fn approved(&mut self, now: u64, id: &NodeId) {
        if self.conns.get(id).is_some_and(|c| c.stage == Stage::Waiting) {
            self.welcome(now, id);
        }
    }
    /// 告诉已证明身份的来客：NOK、网络设置和成员表全量。
    fn welcome(&mut self, now: u64, id: &NodeId) {
        self.commit(now);
        let w = Welcome { dsa: self.me.dsa_public().to_vec(), noks: self.st.noks.info(now), net: self.net_info() };
        let (Some(i), Some(c)) = (self.at(id), self.conns.get_mut(id)) else { return };
        (c.stage, c.net, c.map, c.had) = (Stage::Member, self.net, 0, None);
        self.gave_nok(i);
        self.send(id, &Notice::Welcome(w));
        self.sync(id, &mut Round::default());
    }

    /// 记下该成员有最新的 NOK，并且存盘：踢出它时，据此决定要不要轮换。
    fn gave_nok(&mut self, i: usize) {
        let nok = self.st.noks.latest();
        self.save |= std::mem::replace(&mut self.st.nodes[i].nok, nok) != nok;
    }

    // ---- 成员的报告 ----

    fn hello(&mut self, now: u64, id: &NodeId, h: Hello) {
        let Some(i) = self.at(id) else { return };
        let known = self.st.map.version();
        // 成员的版本反而更新，说明本机的状态是从备份恢复的。签一个更新的版本，否则成员会一直拒绝
        // 控制台启用或停用时，两边的成员表不是同一种，版本相同它也不会再收
        if h.version > known || h.version == known && h.held.is_some() != self.views.is_some() {
            self.changed(now);
        }
        if h.version > known && !std::mem::replace(&mut self.warned, true) {
            let name = &self.st.map.members()[i].name;
            let what = format!("{name} 手里的成员表比本机的新：控制器的状态可能退回过（从备份恢复，或者断电）。请核对最近移出的成员和用过的加入码");
            self.out.push_back(Action::Warn(what));
        }
        let c = self.conns.get_mut(id).unwrap();
        (c.map, c.online, c.net, c.had) = (if h.full || h.version > known { 0 } else { h.version }, 0, 0, None);
        let fresh = c.stage != Stage::Online;
        c.stage = Stage::Online;
        if fresh {
            self.st.map.set_online(id, true);
            self.online_changed(now, i);
        }
        let n = &mut self.st.nodes[i];
        n.seen = now;
        n.platform = clip(&h.platform);
        self.gave_nok(i);
        if h.nok != self.st.noks.latest() {
            let keys = self.st.noks.info(now);
            self.send(id, &Notice::Nok { keys });
        }
        self.offer(now, i, h.offer);
        self.edit(now, id, |m| m.cipher = h.cipher);
        self.reach(now, id, h.reach);
        self.commit(now);
        if let (Some(held), Some(s)) = (h.held, self.sheets.as_ref().and_then(|s| s.get(id)))
            && held.members == s.set.key
        {
            let had = Had { set: s.set.clone(), view: held.view, online: None };
            self.conns.get_mut(id).unwrap().had = Some(had);
        }
        self.sync(id, &mut Round::default());
        if fresh {
            self.sought(now, id);
        }
    }
    /// 它不在或者正在重启时有人找过它：现在让双方见面，不必等对方再问，也不受 PAIR_GAP 限制。
    fn sought(&mut self, now: u64, id: &NodeId) {
        let asked = |n: &Node| n.limit.asked.iter().any(|a| a.0 == *id && a.1 <= now && now < a.1 + PAIR_GAP);
        let online = |n: &Node| self.conns.get(&n.id).is_some_and(|c| c.stage == Stage::Online);
        let known = |n: &Node| self.sees(&n.id, id) && self.sees(id, &n.id);
        let list: Vec<NodeId> = self.st.nodes.iter().filter(|n| n.id != *id && asked(n) && online(n) && known(n)).map(|n| n.id).collect();
        for x in list {
            self.meet(&x, id);
            self.meet(id, &x);
        }
    }
    /// 记下宣告的内容；新出现的按自动批准规则处理，管理员撤销过的除外。
    fn offer(&mut self, now: u64, i: usize, mut new: Offer) {
        let (id, mut seen) = (self.st.nodes[i].id, HashSet::new());
        new.routes.retain(|r| self.routable(r) && seen.insert(*r));
        new.routes.truncate(ROUTES);
        let mut seen = HashSet::new();
        new.lend.retain(|p| self.routable(p) && seen.insert(*p));
        new.lend.truncate(ROUTES);
        let mut seen = HashSet::new();
        new.borrow.retain(|l| l.via != id && self.routable(&Prefix::host(l.ip)) && seen.insert(l.ip));
        new.borrow.truncate(LOANS);
        let n = &mut self.st.nodes[i];
        if n.offer == new {
            return;
        }
        let tags = &self.st.map.members()[i].tags;
        let rules: Vec<&Auto> = self.st.settings.auto.iter().filter(|a| a.tag.as_ref().is_none_or(|t| tags.contains(t))).collect();
        for r in new.routes.iter().filter(|r| !n.offer.routes.contains(r) && !n.denied.routes.iter().any(|d| d.overlaps(r))) {
            if rules.iter().any(|a| a.routes.iter().any(|x| x.covers(r))) {
                add(&mut n.grant.routes, *r);
            }
        }
        // 成员可以不停地换网段；记不下时只留与现在的宣告有关的
        if n.grant.routes.len() > GRANTS {
            n.grant.routes.retain(|g| new.routes.iter().any(|r| g.covers(r)));
        }
        if rules.iter().any(|a| a.ips) {
            for p in ips(&new).filter(|p| !ips(&n.offer).any(|x| x == *p) && !n.denied.ips.iter().any(|d| d.overlaps(p))) {
                add(&mut n.grant.ips, p);
            }
        }
        if n.grant.ips.len() > GRANTS {
            n.grant.ips.retain(|g| ips(&new).any(|p| g.covers(&p)));
        }
        n.grant.exit |= new.exit.any() && !n.offer.exit.any() && !n.denied.exit && rules.iter().any(|a| a.exit);
        n.grant.relay |= new.relay && !n.offer.relay && !n.denied.relay && rules.iter().any(|a| a.relay);
        n.offer = new;
        self.save = true;
        self.edit(now, &id, |_| {});
    }
    fn reach(&mut self, now: u64, id: &NodeId, mut new: Reach) {
        let Some(i) = self.at(id) else { return };
        let mut seen = HashSet::new();
        new.at.iter_mut().for_each(|e| e.addr.set_ip(e.addr.ip().to_canonical()));
        new.at.retain(|e| e.addr.port() != 0 && self.routable(&Prefix::host(e.addr.ip())) && seen.insert(*e));
        limit_ends(&mut new.at);
        new.at.truncate(ENDPOINTS);
        new.carriers.sort();
        new.carriers.dedup();
        let old = std::mem::replace(&mut self.st.nodes[i].reach, new);
        if self.st.map.members()[i].relay && old.at != self.st.nodes[i].reach.at {
            self.net_changed(now);
        }
    }

    /// 双方各得到对方的端点，随即互相打洞。
    fn connect(&mut self, now: u64, id: &NodeId, to: NodeId) {
        if to == *id {
            return;
        }
        self.commit(now);
        if !(self.sees(id, &to) && self.sees(&to, id)) {
            return self.no_peer(id, to, "没有这个成员");
        }
        self.meet(id, &to);
        let Some(i) = self.at(id) else { return };
        let asked = &mut self.st.nodes[i].limit.asked;
        asked.retain(|a| a.1 <= now && now < a.1 + PAIR_GAP);
        if asked.iter().any(|a| a.0 == to) {
            return;
        }
        asked.push((to, now));
        if self.conns.get(&to).is_some_and(|c| c.stage == Stage::Online) {
            self.meet(&to, id);
        }
    }
    /// 把 about 的端点告诉 id。id 的成员表里还没有 about 的最新记录时，先补上，否则它不会理会对方的握手。
    fn meet(&mut self, id: &NodeId, about: &NodeId) {
        let Some(n) = self.at(about).map(|i| &self.st.nodes[i]) else { return };
        let online = self.st.map.get(about).is_some_and(|m| m.online);
        let p = Peer { id: *about, online, reach: n.reach.clone(), relays: self.relays() };
        if self.conns[id].map < n.rev || self.sheets.is_some() {
            self.sync(id, &mut Round::default());
        }
        self.send(id, &Notice::Peer(p));
    }
    /// 控制器自己，加上已批准、在线、报告过端点的中继成员。
    fn relays(&self) -> Vec<Relay> {
        let own = (!self.site.relay.is_empty()).then(|| Relay { id: self.me.id(), at: self.site.relay.clone() });
        let pairs = self.st.map.members().iter().zip(&self.st.nodes);
        let usable = pairs.filter(|(m, n)| m.relay && m.online && !n.reach.at.is_empty());
        own.into_iter().chain(usable.map(|(m, n)| Relay { id: m.id, at: n.reach.at.clone() })).take(RELAYS).collect()
    }
    fn net_info(&self) -> Net {
        let s = &self.st.settings;
        Net {
            name: s.name.clone(),
            pool: s.pool,
            dns: s.dns.clone(),
            search: s.search.clone(),
            fec: s.fec,
            carriers: s.carriers.clone(),
            reflect: self.site.reflect.clone(),
            relays: self.relays(),
        }
    }

    // ---- 成员表 ----

    /// 成员在表中的位置；st.nodes 与 map.members() 次序相同。
    pub(crate) fn at(&self, id: &NodeId) -> Option<usize> {
        self.st.nodes.binary_search_by(|n| n.id.cmp(id)).ok()
    }
    fn used(&self) -> HashSet<Ipv4Addr> {
        self.st.map.members().iter().filter_map(|m| m.ip4).collect()
    }
    /// 改动一条记录，并重新得出其中需要批准的部分。
    pub(crate) fn edit(&mut self, now: u64, id: &NodeId, f: impl FnOnce(&mut Member)) {
        let Some(i) = self.at(id) else { return };
        let mut m = self.st.map.members()[i].clone();
        f(&mut m);
        let n = &self.st.nodes[i];
        let held = m.bridge.len();
        let granted = |r: &&Prefix| self.routable(r) && n.grant.routes.iter().any(|g| g.covers(r));
        m.routes = n.offer.routes.iter().filter(granted).copied().collect();
        m.exit = if n.grant.exit { n.offer.exit } else { Exit::default() };
        let relay = std::mem::replace(&mut m.relay, n.grant.relay && n.offer.relay);
        m.bridge = if n.grant.bridge { self.bridged(&m, &n.bridge) } else { vec![] };
        let lend = n.offer.lend.iter().filter(|p| self.routable(p) && n.grant.ips.iter().any(|g| g.covers(p))).copied().collect();
        let lend = std::mem::replace(&mut m.lend, lend) != m.lend;
        let loans = self.borrowed(&m, n);
        let returned = m.loans.iter().any(|l| !loans.contains(l));
        m.loans = loans;
        let relay = relay != m.relay;
        let freed = m.bridge.len() < held;
        if self.st.map.set(m) {
            self.st.nodes[i].rev = DIRTY;
            self.changed(now);
        }
        if freed {
            self.rebridge(now);
        }
        if lend || returned {
            self.relend(now);
        }
        if relay {
            self.net_changed(now);
        }
    }
    /// 借用的地址里可以给它的部分：双方都获准，出借者现在还拿得出来，也没有别人先借走。
    fn borrowed(&self, m: &Member, n: &Node) -> Vec<Loan> {
        let ok = |l: &&Loan| {
            let lent = self.st.map.get(&l.via).is_some_and(|o| o.lend.iter().any(|p| p.contains(l.ip)));
            let granted = self.routable(&Prefix::host(l.ip)) && n.grant.ips.iter().any(|g| g.contains(l.ip));
            lent && granted && l.via != m.id && !self.st.map.members().iter().any(|o| o.id != m.id && o.loans.contains(l))
        };
        n.offer.borrow.iter().filter(ok).copied().collect()
    }
    /// 出借的有变，或者有人归还：重新得出各成员借到的。已经借到的不会被别人抢走。
    fn relend(&mut self, now: u64) {
        let asked = self.st.nodes.iter().filter(|n| !n.offer.borrow.is_empty()).map(|n| n.id);
        for id in asked.collect::<Vec<_>>() {
            self.edit(now, &id, |_| {});
        }
    }
    /// 有人撤下了桥接的设备：以前因为被它占着而没有收下的登记，现在可能可以收了，例如设备搬到了别人的网桥上。
    fn rebridge(&mut self, now: u64) {
        let pairs = self.st.map.members().iter().zip(&self.st.nodes);
        let waiting = pairs.filter(|(m, n)| n.grant.bridge && m.bridge.len() < n.bridge.len());
        for id in waiting.map(|x| x.0.id).collect::<Vec<_>>() {
            self.edit(now, &id, |_| {});
        }
    }
    /// 桥接登记里可以接受的部分：地址在该成员已批准的网段内，地址和 MAC 都不属于别的成员，也没有被别人先登记，
    /// 否则就能冒充他人，把发给那台设备的帧引到自己这里。
    fn bridged(&self, m: &Member, hosts: &[(IpAddr, Mac)]) -> Vec<(IpAddr, Mac)> {
        if hosts.is_empty() || m.routes.is_empty() {
            return vec![];
        }
        let all = self.st.map.members();
        let others = || all.iter().filter(|x| x.id != m.id).flat_map(|x| &x.bridge);
        let macs: HashSet<Mac> = all.iter().map(|x| x.mac).chain(others().map(|h| h.1)).collect();
        let mut ips: HashSet<IpAddr> = others().map(|h| h.0).collect();
        let ok = |(ip, mac): &(IpAddr, Mac)| {
            let unicast = mac.0[0] & 1 == 0 && mac.0 != [0; 6];
            unicast && !macs.contains(mac) && m.routes.iter().any(|r| r.contains(*ip)) && ips.insert(*ip)
        };
        hosts.iter().copied().filter(ok).collect()
    }
    /// 能否作为成员提供的网段，或隧道之外的端点。地址池和本网络的 IPv6 段归控制器分配，默认路由另有出口。
    pub(crate) fn routable(&self, p: &Prefix) -> bool {
        let own = [self.st.settings.pool, Some(net6(&self.st.map.net()))];
        !LOCAL.iter().chain(own.iter().flatten()).any(|x| x.overlaps(p))
    }
    pub(crate) fn unique_name(&self, want: &str) -> String {
        let taken: HashSet<&str> = self.st.map.members().iter().map(|m| &m.name[..]).collect();
        let numbered = (2..).map(|i| {
            let tail = format!("-{i}");
            format!("{}{tail}", want[..want.len().min(63 - tail.len())].trim_end_matches('-'))
        });
        let mut all = std::iter::once(want.to_string()).chain(numbered);
        all.find(|n| !taken.contains(&n[..])).expect("总有不重复的")
    }
    /// 移除成员，换掉他们知道的 NOK，立即通知所有人。
    pub(crate) fn kick(&mut self, now: u64, ids: &[NodeId]) {
        let (mut rotate, mut freed, mut lent) = (false, false, false);
        for id in ids {
            let Some(i) = self.at(id) else { continue };
            rotate |= self.st.nodes.remove(i).nok == self.st.noks.latest();
            if let Some(m) = self.st.map.remove(id) {
                self.net += m.relay as u64;
                freed |= !m.bridge.is_empty();
                lent |= !(m.lend.is_empty() && m.loans.is_empty());
            }
            self.st.gone.push((*id, DIRTY));
            if self.conns.contains_key(id) {
                self.send(id, &Notice::Removed { reason: "已被管理员移出网络".into() });
                self.close(now, id);
            }
        }
        while self.st.gone.len() > GONE {
            self.st.floor = self.st.gone.remove(0).1.min(self.st.map.version() + 1);
        }
        self.changed(now);
        if freed {
            self.rebridge(now);
        }
        if lent {
            self.relend(now);
        }
        if rotate {
            self.rotate(now);
        }
        self.push(now);
    }
    pub(crate) fn rotate(&mut self, now: u64) {
        self.st.noks.rotate(now);
        (self.save, self.doors) = (true, true);
        let (keys, latest) = (self.st.noks.info(now), self.st.noks.latest());
        let data: Arc<[u8]> = encode(&Notice::Nok { keys }).into();
        for (id, c) in &self.conns {
            if matches!(c.stage, Stage::Member | Stage::Online) {
                self.out.push_back(Action::Send { to: *id, data: data.clone() });
                if let Ok(i) = self.st.nodes.binary_search_by(|n| n.id.cmp(id)) {
                    self.st.nodes[i].nok = latest;
                }
            }
        }
    }

    // ---- 推送 ----

    pub(crate) fn changed(&mut self, now: u64) {
        (self.dirty, self.save, self.now) = (true, true, now);
        self.schedule(now);
    }
    pub(crate) fn net_changed(&mut self, now: u64) {
        self.net += 1;
        self.schedule(now);
    }
    fn online_changed(&mut self, now: u64, i: usize) {
        self.online += 1;
        if self.st.map.members()[i].relay {
            self.net += 1;
        }
        self.schedule(now);
    }
    /// 平静时立即推送；接连改动时隔一阵一并推送。在线的成员越多，间隔越长，控制器的流量因此不随成员数的平方增长。
    fn schedule(&mut self, now: u64) {
        if self.push_at == 0 {
            self.push_at = now.max(self.last_push + 2 + self.conns.len() as u64 / 100);
        }
    }
    /// 给还没有签名的改动定一个版本。版本取 Unix 秒，因此即使状态从旧备份恢复，之后的版本仍然更新。
    fn commit(&mut self, now: u64) {
        if !std::mem::take(&mut self.dirty) {
            return;
        }
        let v = now.max(self.st.map.version() + 1);
        for rev in self.st.nodes.iter_mut().map(|n| &mut n.rev).chain(self.st.gone.iter_mut().map(|g| &mut g.1)) {
            if *rev == DIRTY {
                *rev = v;
            }
        }
        let me = &self.me;
        self.st.map.seal(v, now + VALID, |m| me.sign(m));
        let fresh = std::mem::take(&mut self.fresh);
        let old = self.sheets.take().filter(|_| !fresh);
        self.sheets = self.views.as_ref().map(|views| {
            let mut s = Sheets::new(&self.st.map, views, old);
            s.sig = me.sign(&digest_root(&self.st.map.net(), v, now + VALID, &s.root()));
            s
        });
        self.save = true;
    }
    /// 让某个连接跟上当前版本。round 存放本轮已写好的内容，相同的共用一份。
    fn sync(&mut self, id: &NodeId, round: &mut Round) {
        let version = self.st.map.version();
        let Some(c) = self.conns.get(id) else { return };
        let stale = c.online != self.online;
        let (mut out, mut had) = (vec![], None);
        if let Some((all, own)) = self.sheets.as_ref().and_then(|s| Some((s, s.get(id)?))) {
            // 没有 had 就是手里还没有自己的一份，或者是全员的成员表，都要从头给
            let old = c.had.as_ref();
            let set = &own.set;
            if c.map != version || old.is_none() {
                let base = if old.is_some() { c.map } else { 0 };
                let key = (base, old.map_or([0; 32], |h| h.set.key), set.key);
                let (base, parts) = round.maps.entry(key).or_insert_with(|| self.part(base, old.map(|h| &*h.set), set));
                out.extend(parts.iter().cloned());
                let view = (*base == 0 || old.is_none_or(|h| h.view != own.key)).then_some(&*own.view);
                out.extend(pack(self.st.map.last(*base, view, all.path(id), &all.sig)));
            }
            let mut online = old.filter(|h| h.set.key == set.key).and_then(|h| h.online.clone());
            if stale || online.is_none() {
                let ids = set.ids.iter().filter_map(|id| self.st.map.get(id)).collect::<Vec<_>>();
                let bits = round.online.entry(set.key).or_insert_with(|| crate::map::online(ids.into_iter()));
                if online.as_ref() != Some(bits) {
                    out.push(encode(&Notice::Online { version, bits: bits.clone() }).into());
                    online = Some(bits.clone());
                }
            }
            had = Some(Had { set: set.clone(), view: own.key, online });
        } else {
            let base = if c.had.is_some() { 0 } else { c.map };
            if base != version || c.had.is_some() {
                let (_, parts) = round.maps.entry((base, [0; 32], [0; 32])).or_insert_with(|| (base, pack(self.delta(base)).collect()));
                out.extend(parts.iter().cloned());
            }
            if stale {
                out.push(encode(&Notice::Online { version, bits: self.st.map.online() }).into());
            }
        }
        if c.net != self.net {
            out.push(encode(&Notice::Net(self.net_info())).into());
        }
        self.out.extend(out.into_iter().map(|data| Action::Send { to: *id, data }));
        let c = self.conns.get_mut(id).unwrap();
        (c.map, c.online, c.net, c.had) = (version, self.online, self.net, had);
    }
    /// 从 base 到当前版本，看得见的成员从 old 变成 new，都有哪些更新；接不上时给全量，此时返回的起始版本是 0。
    fn part(&self, base: u64, old: Option<&Set>, new: &Set) -> Parts {
        let map = &self.st.map;
        let all = || new.ids.iter().filter_map(|id| self.at(id)).map(|i| (&map.members()[i], &self.st.nodes[i]));
        let changed: Vec<&Member> = all().filter(|(m, n)| n.rev > base || !old.is_some_and(|o| o.has(&m.id))).map(|x| x.0).collect();
        let removed: Vec<NodeId> = old.iter().flat_map(|o| &o.ids).filter(|id| !new.has(id)).copied().collect();
        let full = base == 0 || changed.len() + removed.len() >= new.ids.len();
        let (base, updates) = if full { (0, map.shared(0, all().map(|x| x.0), vec![])) } else { (base, map.shared(base, changed.into_iter(), removed)) };
        (base, pack(updates).collect())
    }
    /// 从 base 到当前版本的更新。base 太旧或不认识时给全量。
    fn delta(&self, base: u64) -> Vec<Update> {
        let (map, st) = (&self.st.map, &self.st);
        let changed = |base| map.members().iter().zip(&st.nodes).filter(move |(_, n)| n.rev > base).map(|(m, _)| m);
        let removed: Vec<NodeId> = st.gone.iter().filter(|g| g.1 > base).map(|g| g.0).collect();
        let full = base == 0 || base < st.floor || base > map.version() || changed(base).count() + removed.len() >= map.members().len();
        if full { map.update(0, changed(0), vec![]) } else { map.update(base, changed(base), removed) }
    }
    fn push(&mut self, now: u64) {
        self.commit(now);
        (self.last_push, self.push_at) = (now, 0);
        let ids: Vec<NodeId> = self.conns.iter().filter(|(_, c)| c.stage == Stage::Online).map(|(id, _)| *id).collect();
        let mut round = Round::default();
        for id in ids {
            self.sync(&id, &mut round);
        }
    }

    /// 处理到期的事情，返回下次应当调用的时刻（Unix 秒）。每次输入之后也要调用，因为下次的时刻可能提前。
    /// 系统时间可能被调整，所以最多等一小时就再调用一次。
    pub fn poll(&mut self, now: u64) -> u64 {
        // 系统时间被往回调时，以前记下的时刻不能停在很远的将来
        self.last_push = self.last_push.min(now);
        if self.push_at > now + 3600 {
            self.push_at = now;
        }
        for c in self.conns.values_mut() {
            c.since = c.since.min(now);
        }
        let late = |c: &Conn| c.stage == Stage::Guest && c.since + GUEST_TIME <= now;
        for id in self.conns.iter().filter(|(_, c)| late(c)).map(|(id, _)| *id).collect::<Vec<_>>() {
            self.close(now, &id);
        }
        // 写不进磁盘时先不轮换：重启之后不认得新的，还要让全网再换回来
        let rotates = self.rotates_at().filter(|_| !self.stuck);
        if rotates.is_some_and(|t| t <= now) {
            self.rotate(now);
            self.vital = true; // 没有存盘的 NOK 发了出去，重启之后就没有人连得上了
        }
        let current = self.st.noks.current(now).map_or(0, |n| n.id);
        self.doors |= std::mem::replace(&mut self.current, current) != current;
        // 正被来客使用的加入码不能删，否则对方的包就认不出来了
        let codes = self.st.codes.len();
        let (conns, pending) = (&self.conns, &self.st.pending);
        self.st
            .codes
            .retain(|c| c.ends().saturating_add(CODE_KEPT) > now || pending.iter().any(|p| p.code == c.id) || conns.values().any(|x| x.via == Via::Code(c.id)));
        if self.st.codes.len() != codes {
            (self.save, self.doors) = (true, true);
        }
        if self.renews_at().is_some_and(|t| t <= now) {
            self.dirty = true;
            self.push_at = now;
        }
        if self.push_at != 0 && self.push_at <= now {
            self.push(now);
        }
        // 监听端自己的那个成员在同一个进程里，不必等：来客一入网就会给它发数据，它要先认得对方。
        let me = self.me.id();
        if self.conns.get(&me).is_some_and(|c| c.stage == Stage::Online) {
            self.commit(now);
            self.sync(&me, &mut Round::default());
        }
        let live = self.live.tidy(now);
        let (late, jobs) = self.jobs.tidy(now);
        for (from, id) in late {
            self.send(&from, &Notice::Enough { id: id.clone() });
            self.out.push_back(Action::Packed { id, result: Err("设备没有在预定时间内交来资料".into()) });
        }
        let guests = self.conns.values().filter(|c| c.stage == Stage::Guest).map(|c| c.since + GUEST_TIME);
        let codes = self.st.codes.iter().map(|c| c.ends().saturating_add(CODE_KEPT)).filter(|t| *t > now);
        let push = (self.push_at != 0).then_some(self.push_at);
        let rotates = self.rotates_at().filter(|_| !self.stuck);
        let all = guests.chain(codes).chain(push).chain(rotates).chain(self.renews_at()).chain(self.st.noks.next(now)).chain(live).chain(jobs);
        all.min().unwrap_or(u64::MAX)
    }
    fn rotates_at(&self) -> Option<u64> {
        let days = self.st.settings.rotate_days as u64;
        (days != 0).then(|| self.st.noks.since().saturating_add(days * DAY))
    }
    fn renews_at(&self) -> Option<u64> {
        (self.st.map.version() != 0).then(|| (self.st.map.expires() + RENEW).saturating_sub(VALID))
    }

    /// 一张加入码的完整内容。
    pub(crate) fn join_code(&self, c: &Code) -> JoinCode {
        let addrs = self.st.settings.addrs.clone();
        JoinCode { control: self.me.id(), net: self.st.map.net(), key: c.key.clone(), expires: c.expires, addrs }
    }
    /// 断开经某张加入码连上、还没有证明自己是成员的连接：密钥已不再认得。已经入网的照旧，它手里有 NOK。
    /// 其中可能有正要重新加入的成员，不能对它说“拒绝”，否则它会丢掉整个网络；断开之后它会用 NOK 重连。
    pub(crate) fn drop_guests(&mut self, now: u64, code: u32) {
        let new = |c: &Conn| c.via == Via::Code(code) && matches!(c.stage, Stage::Guest | Stage::Waiting);
        let conns = self.conns.iter().filter(|(_, c)| new(c)).map(|(id, _)| (*id, self.at(id).is_some()));
        for (id, member) in conns.collect::<Vec<_>>() {
            if member { self.close(now, &id) } else { self.deny(now, &id, "加入码已作废") }
        }
    }
    /// 换地址池：不在新池里的成员重新分配。
    pub(crate) fn renumber(&mut self, now: u64) -> Result<(), String> {
        let pool = self.st.settings.pool;
        let outside = |m: &&Member| match (pool, m.ip4) {
            (Some(p), Some(a)) => !p.contains(a.into()) || edge(&p, a),
            (p, a) => p.is_some() != a.is_some(),
        };
        let mut used = self.used();
        let mut plan = HashMap::new();
        for m in self.st.map.members().iter().filter(outside) {
            let ip4 = match &pool {
                Some(p) => Some(allocate(p, &used, &mut self.st.cursor).ok_or("新的地址池太小，放不下现有的成员")?),
                None => None,
            };
            used.extend(ip4);
            plan.insert(m.id, ip4);
        }
        // 不改地址的也要过一遍：已批准的网段可能与新的地址池重叠
        for id in self.st.nodes.iter().map(|n| n.id).collect::<Vec<_>>() {
            self.edit(now, &id, |m| m.ip4 = plan.get(&id).copied().unwrap_or(m.ip4));
        }
        Ok(())
    }
}

/// 一轮推送里各台设备共用的内容，已经写成字节。
#[derive(Default)]
struct Round {
    /// 起始版本、原来和现在看得见的成员；得到真正的起始版本和各条消息。
    maps: HashMap<(u64, [u8; 32], [u8; 32]), Parts>,
    online: HashMap<[u8; 32], Vec<u8>>,
}
type Parts = (u64, Vec<Arc<[u8]>>);
fn pack(updates: Vec<Update>) -> impl Iterator<Item = Arc<[u8]>> {
    updates.into_iter().map(|u| encode(&Notice::Map(u)).into())
}

/// 宣告里涉及的全部地址：拿出来的，和想借的。
pub(crate) fn ips(o: &Offer) -> impl Iterator<Item = Prefix> {
    o.lend.iter().copied().chain(o.borrow.iter().map(|l| Prefix::host(l.ip)))
}

/// 不能用作网段和端点的地址：本机、回环、链路本地、组播和保留地址。
const LOCAL: [Prefix; 7] =
    [v4([0, 0, 0, 0], 8), v4([127, 0, 0, 0], 8), v4([169, 254, 0, 0], 16), v4([224, 0, 0, 0], 3), v6(0, 127), v6(0xFE80, 10), v6(0xFF00, 8)];
const fn v4(a: [u8; 4], len: u8) -> Prefix {
    Prefix { addr: IpAddr::V4(Ipv4Addr::new(a[0], a[1], a[2], a[3])), len }
}
const fn v6(head: u16, len: u8) -> Prefix {
    Prefix { addr: IpAddr::V6(Ipv6Addr::new(head, 0, 0, 0, 0, 0, 0, 0)), len }
}

/// 是否为地址池的网络号或广播地址。
pub(crate) fn edge(pool: &Prefix, a: Ipv4Addr) -> bool {
    let hosts = u32::MAX.checked_shr(pool.len as u32).unwrap_or(0);
    [0, hosts].contains(&(a.to_bits() & hosts))
}
/// 成员自报的端点里，同一地址、同一条线路最多收多少个；同一条线路的超出时先留 UDP。
fn limit_ends(at: &mut Vec<Endpoint>) {
    let mut same = HashMap::new();
    let mut take = |key: IpAddr, most: usize| {
        let n = same.entry(key).or_insert(0);
        *n += 1;
        *n <= most
    };
    at.retain(|e| take(e.addr.ip(), SAME_IP));
    let mut keep = vec![true; at.len()];
    for udp in [true, false] {
        for (e, keep) in at.iter().zip(&mut keep).filter(|x| (x.0.carrier == Carrier::Udp) == udp) {
            if let IpAddr::V6(ip) = e.addr.ip() {
                *keep = take(IpAddr::V6((ip.to_bits() >> 64 << 64 | !0 >> 64).into()), SAME_NET);
            }
        }
    }
    let mut keep = keep.into_iter();
    at.retain(|_| keep.next().unwrap());
}
/// 从 cursor 起找第一个空的地址。
fn allocate(pool: &Prefix, used: &HashSet<Ipv4Addr>, cursor: &mut u32) -> Option<Ipv4Addr> {
    let IpAddr::V4(base) = pool.addr else { return None };
    let hosts = u32::MAX.checked_shr(pool.len as u32).unwrap_or(0).checked_sub(1)?;
    *cursor %= hosts.max(1);
    // 连续试过的地址个数比已用的多一个，必有空位
    for _ in 0..hosts.min(used.len() as u32 + 1) {
        let a = Ipv4Addr::from(base.to_bits() + 1 + *cursor);
        *cursor = (*cursor + 1) % hosts;
        if !used.contains(&a) {
            return Some(a);
        }
    }
    None
}
/// 合法的主机名：小写字母、数字和单个短横线，最长 63 个字符。
pub(crate) fn tidy_name(s: &str) -> String {
    let words = s.split(|c: char| !c.is_ascii_alphanumeric()).filter(|w| !w.is_empty());
    let mut name = words.collect::<Vec<_>>().join("-").to_ascii_lowercase();
    name.truncate(63);
    let name = name.trim_end_matches('-');
    if name.is_empty() { "node".into() } else { name.into() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        for (raw, want) in [("My PC", "my-pc"), ("--a__b--", "a-b"), ("张三的 Mac", "mac"), ("电脑", "node"), ("", "node"), ("\u{1b}[31mx", "31mx")] {
            assert_eq!(tidy_name(raw), want);
        }
        assert_eq!(tidy_name(&"ab-".repeat(40)).len(), 62);
        assert_eq!(tidy_name(&"x".repeat(100)).len(), 63);
    }
    #[test]
    fn allocation() {
        let pool: Prefix = "10.0.0.0/28".parse().unwrap();
        let (mut used, mut cursor) = (HashSet::new(), 0);
        for i in 1..=14 {
            assert_eq!(allocate(&pool, &used, &mut cursor), Some([10, 0, 0, i].into()));
            used.insert(Ipv4Addr::new(10, 0, 0, i));
        }
        assert_eq!(allocate(&pool, &used, &mut cursor), None);
        // 空出两个：从上次的位置往后找，不马上重用刚空出来的
        used.remove(&Ipv4Addr::new(10, 0, 0, 9));
        used.remove(&Ipv4Addr::new(10, 0, 0, 3));
        cursor = 5;
        assert_eq!(allocate(&pool, &used, &mut cursor), Some([10, 0, 0, 9].into()));
        assert_eq!(allocate(&"10.0.0.0/32".parse().unwrap(), &HashSet::new(), &mut 0), None);
        assert_eq!(allocate(&"10.0.0.0/30".parse().unwrap(), &HashSet::new(), &mut 7), Some([10, 0, 0, 2].into()));
        assert!(edge(&pool, [10, 0, 0, 0].into()) && edge(&pool, [10, 0, 0, 15].into()) && !edge(&pool, [10, 0, 0, 14].into()));
    }

    fn guest(n: u8, name: &str) -> Pending {
        let (id, kem) = (NodeId([n; 32]), vec![n; kem::PUBLIC]);
        Pending { id, kem, name: name.into(), platform: String::new(), cipher: Cipher::Aes, code: 1, tags: vec![], since: 0 }
    }
    /// MAC 或 IPv6 与别人相同时加盐；名称相同时加编号，长度不超限。
    #[test]
    fn conflicts() {
        let mut c = Controller::new(Arc::new(Identity::generate()), 1000, Settings::default()).unwrap();
        let long = "x".repeat(63);
        c.admit(1000, guest(1, &long)).unwrap();
        let (net, first, next) = (c.st.map.net(), NodeId([1; 32]), NodeId([2; 32]));
        c.edit(1000, &first, |m| m.mac = derive_mac(&next, 0));
        c.admit(1000, guest(2, &long)).unwrap();
        let m = c.st.map.get(&next).unwrap().clone();
        assert_eq!((m.mac, m.ip6), (derive_mac(&next, 1), derive_ip6(&net, &next, 1)));
        assert_eq!(m.name, format!("{}-2", "x".repeat(61)));
        let third = NodeId([3; 32]);
        c.edit(1000, &first, |m| m.ip6 = derive_ip6(&net, &third, 0));
        c.edit(1000, &next, |m| m.ip6 = derive_ip6(&net, &third, 1));
        c.admit(1000, guest(3, "y")).unwrap();
        assert_eq!(c.st.map.get(&third).unwrap().ip6, derive_ip6(&net, &third, 2));
        // 重复的地址存盘后读不回来
        c.edit(1000, &first, |m| m.mac = derive_mac(&next, 1));
        c.commit(1000);
        assert!(Controller::load(c.me.clone(), &c.save()).err().unwrap().contains("重复"));
    }
    /// 移除的成员太多时，落后的客户端改取全量，而不是漏掉早先的移除。
    #[test]
    fn forgotten_removals() {
        let mut c = Controller::new(Arc::new(Identity::generate()), 1000, Settings::default()).unwrap();
        for i in 1..=20 {
            c.admit(1000, guest(i, "n")).unwrap();
        }
        c.commit(1000);
        let base = c.st.map.version();
        c.st.gone = (0..GONE as u64).map(|i| (NodeId([99; 32]), i / 2)).collect();
        c.kick(1000, &[NodeId([5; 32])]);
        assert_eq!((c.st.gone.len(), c.st.floor), (GONE, 0));
        let u = c.delta(base);
        assert_eq!((u[0].base, &u[0].removed[..], u[0].changed.len()), (base, &[NodeId([5; 32])][..], 0));
        // 5 号的移除记录排到最前，下次就被挤掉
        c.st.gone.rotate_right(1);
        let kicked = c.st.map.version();
        c.kick(1000, &[NodeId([6; 32])]);
        let u = c.delta(base);
        assert_eq!((u[0].base, u[0].changed.len()), (0, 18));
        assert_eq!(c.delta(kicked)[0].removed, [NodeId([6; 32])]);
        // 又加入的不再算作已移除
        c.admit(1000, guest(6, "n")).unwrap();
        c.commit(1000);
        let u = c.delta(kicked);
        assert_eq!((u[0].base, u[0].removed.len(), u[0].changed[0].id), (kicked, 0, NodeId([6; 32])));
    }
}
