//! 流量记录：设备上报的连接，写明两端是谁、依据哪条策略。消息见 [`wwg_control::flow`]。
//!
//! 一条连接很长时，设备分几次报，盘上就有几行；查询时按编号合成一条。

use crate::error::{Fail, Result};
use crate::http::Request;
use crate::model::{Kind, State};
use crate::plan::{Reasons, place};
use crate::roll::{Roll, Stamped};
use crate::util::Time;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use wwg_control::MemberInfo;
use wwg_control::flow::Flow;
use wwg_control::view::Target;
use wwg_crypto::NodeId;

/// 两份文件各不超过这么大，合计约十万条。
const FULL: u64 = 32 << 20;
/// 一页最多这么多条。NetBird 允许 50,000，这里为了省内存少一些，应答里的 `page_size` 写的是实际的。
const PAGE: usize = 5000;

/// 一端是什么。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum What {
    Peer,
    HostResource,
    SubnetResource,
    DomainResource,
    #[default]
    #[serde(other)]
    Unknown,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct End {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    id: String,
    what: What,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    name: String,
    at: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    dns: String,
}
/// 盘上的一行。
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Row {
    by: NodeId,
    id: u64,
    got: Time,
    since: Time,
    until: Time,
    from: End,
    to: End,
    proto: u8,
    ours: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    user: String,
    /// 策略的编号和名称。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    why: Option<(String, String)>,
    start: bool,
    end: bool,
    drops: u32,
    rx: (u64, u64),
    tx: (u64, u64),
}
impl Stamped for Row {
    fn at(&self) -> Time {
        self.got
    }
}
impl Row {
    fn key(&self) -> (NodeId, u64) {
        (self.by, self.id)
    }
    fn routed(&self) -> bool {
        self.from.what != What::Peer || self.to.what != What::Peer
    }
    /// 同一条连接后来的一段。
    fn join(&mut self, r: Row) {
        let more = |a: &mut (u64, u64), b: (u64, u64)| *a = (a.0.saturating_add(b.0), a.1.saturating_add(b.1));
        more(&mut self.rx, r.rx);
        more(&mut self.tx, r.tx);
        self.drops = self.drops.saturating_add(r.drops);
        (self.start, self.end) = (self.start | r.start, self.end | r.end);
        (self.since, self.until, self.got) = (self.since.min(r.since), self.until.max(r.until), self.got.max(r.got));
    }
    fn show(&self, st: &State) -> Value {
        let end = |e: &End| {
            let p = e.id.parse().ok().and_then(|id: NodeId| st.peers.get(&id)).filter(|_| e.what == What::Peer);
            let place = p.map(|p| p.place.clone()).unwrap_or_default();
            json!({
                "id": e.id, "type": e.what, "name": e.name, "address": e.at, "os": p.map_or("", |p| &p.info.os),
                "dns_label": e.dns, "geo_location": {"city_name": place.city, "country_code": place.country},
            })
        };
        let user = st.users.get(&self.user);
        let (policy, name) = self.why.clone().unwrap_or_default();
        let icmp = match self.proto {
            1 => 8,
            58 => 128,
            _ => 0,
        };
        let event = |on: bool, kind: &str, at: Time| on.then(|| json!({"type": kind, "timestamp": at}));
        let events = [event(self.start, "TYPE_START", self.since), event(self.drops > 0, "TYPE_DROP", self.until), event(self.end, "TYPE_END", self.until)];
        let id = format!("{:016x}", self.id);
        json!({
            "id": format!("{}-{id}", &self.by.to_string()[..10]), "flow_id": id, "reporter_id": self.by, "receive_timestamp": self.got,
            "source": end(&self.from), "destination": end(&self.to),
            "user": {"id": self.user, "email": user.map_or("", |u| &u.email), "name": user.map_or("", |u| &u.name)},
            "policy": {"id": policy, "name": name}, "icmp": {"type": icmp, "code": 0}, "protocol": self.proto,
            "direction": if self.ours { "EGRESS" } else { "INGRESS" },
            "rx_packets": self.rx.0, "rx_bytes": self.rx.1, "tx_packets": self.tx.0, "tx_bytes": self.tx.1,
            "num_of_starts": self.start as u32, "num_of_ends": self.end as u32, "num_of_drops": self.drops,
            "window_start": self.since, "window_end": self.until, "events": events.into_iter().flatten().collect::<Vec<_>>(),
        })
    }
}

/// 认出地址是谁的。处理一批只做一次。
pub struct Names<'a> {
    st: &'a State,
    members: HashMap<IpAddr, &'a MemberInfo>,
    why: Reasons,
}
impl<'a> Names<'a> {
    pub fn new(st: &'a State, members: &'a [MemberInfo]) -> Names<'a> {
        Names { st, members: members.iter().flat_map(|m| m.member.addrs().map(move |a| (a, m))).collect(), why: Reasons::new(st) }
    }
    /// 这台设备要不要记。
    pub fn wants(&self, id: &NodeId) -> bool {
        self.st.logs(id)
    }
    fn end(&self, (ip, port): (IpAddr, u16), proto: u8, name: &str) -> End {
        let at = if matches!(proto, 6 | 17) { SocketAddr::new(ip, port).to_string() } else { ip.to_string() };
        if let Some(m) = self.members.get(&ip) {
            let id = m.member.id;
            let title = self.st.peers.get(&id).map(|p| p.title.clone()).filter(|t| !t.is_empty());
            let dns = format!("{}.{}", m.member.name, self.st.settings.dns_domain);
            return End { id: id.to_string(), what: What::Peer, name: title.unwrap_or_else(|| m.member.name.clone()), at, dns };
        }
        // 写得最具体的资源。域名解析得来的地址，以设备报的域名为准。
        let all = self.st.networks.values().flat_map(|n| &n.resources).filter(|r| r.1.enabled);
        let fits = all.filter_map(|(id, r)| {
            let (kind, to) = place(&r.address)?;
            let (rank, what) = match (kind, &to) {
                (_, Target::Net(p)) if p.contains(ip) => (p.len as usize, if kind == Kind::Host { What::HostResource } else { What::SubnetResource }),
                (_, Target::Domains(d)) if !name.is_empty() && d.iter().any(|d| under(name, d)) => (1000 + r.address.len(), What::DomainResource),
                _ => return None,
            };
            Some((rank, id, r, what))
        });
        let route = || self.st.routes.iter().filter(|r| r.1.enabled && r.1.network.is_some_and(|n| n.contains(ip)));
        match fits.max_by_key(|f| f.0) {
            Some((_, id, r, what)) => End { id: id.clone(), what, name: r.name.clone(), at, dns: name.into() },
            None => match route().max_by_key(|r| r.1.network.map(|n| n.len)) {
                Some((id, r)) => End { id: id.clone(), what: What::Unknown, name: r.network_id.clone(), at, dns: name.into() },
                None => End { at, dns: name.into(), ..Default::default() },
            },
        }
    }
    fn row(&self, by: NodeId, f: Flow, now: Time) -> Row {
        let name: String = f.name.chars().filter(|c| !c.is_control()).collect();
        let (from, to) = (self.end(f.from, f.proto, ""), self.end(f.to, f.proto, &name));
        let peer: Option<NodeId> = from.id.parse().ok();
        // 只有接收的一端知道放行或者拦下的依据。
        let inside = (to.what != What::Peer).then_some(to.id.as_str());
        let why = (!f.ours).then(|| self.why.find(&peer.unwrap_or(f.peer), &by, inside, f.proto, f.to.1, f.drops > 0)).flatten();
        let user = self.st.peers.get(&peer.unwrap_or(if f.ours { by } else { f.peer })).map(|p| p.user.clone()).unwrap_or_default();
        // 设备的时钟可能不准，不能让它记到将来去。
        let time = |ms: u64| Time(ms.min(now.0 as u64) as i64);
        let (since, until) = (time(f.since), time(f.until));
        let (start, end, drops) = (f.start, f.end, f.drops);
        Row { by, id: f.id, got: now, since: since.min(until), until, from, to, proto: f.proto, ours: f.ours, user, why, start, end, drops, rx: f.rx, tx: f.tx }
    }
}
/// `name` 符合资源的写法：同一个域名，或者 `*.` 下面的。
fn under(name: &str, pattern: &str) -> bool {
    let (name, pattern) = (name.trim_end_matches('.').to_ascii_lowercase(), pattern.to_ascii_lowercase());
    match pattern.strip_prefix("*.") {
        Some(base) => name.strip_suffix(base).is_some_and(|x| x.ends_with('.')),
        None => name == pattern,
    }
}

pub struct Traffic(Roll);
impl Traffic {
    pub fn open(dir: &Path) -> Traffic {
        Traffic(Roll::open(dir, "traffic", FULL))
    }
    /// 返回记下的每一条，写法与查询时相同；`show` 为假时不必费事，返回空的。
    pub fn append(&mut self, by: NodeId, flows: Vec<Flow>, names: &Names, show: bool) -> io::Result<Vec<Value>> {
        let now = Time::now();
        let rows: Vec<Row> = flows.into_iter().map(|f| names.row(by, f, now)).collect();
        self.0.append(&rows)?;
        Ok(rows.iter().filter(|_| show).map(|r| r.show(names.st)).collect())
    }

    /// 按请求里的条件筛选，新的在前，取其中一页。
    pub fn page(&self, req: &Request, st: &State) -> Result<Value> {
        let q = Query::new(req, st)?;
        // 先只记编号和开始的时刻，挑出这一页之后再读一遍内容。
        let mut all: HashMap<(NodeId, u64), (Time, bool)> = HashMap::new();
        for r in self.0.read::<Row>() {
            let e = all.entry(r.key()).or_insert((r.since, false));
            *e = (e.0.min(r.since), e.1 || q.takes(&r));
        }
        let mut keys: Vec<_> = all.into_iter().filter(|x| x.1.1).map(|(k, x)| (x.0, k)).collect();
        keys.sort_unstable_by(|a, b| b.cmp(a));
        let (total, pages) = (keys.len(), keys.len().div_ceil(q.size));
        let keys: Vec<_> = keys.into_iter().skip((q.page - 1).saturating_mul(q.size)).take(q.size).map(|x| x.1).collect();
        let want: HashSet<_> = keys.iter().copied().collect();
        let mut rows: HashMap<_, Row> = HashMap::new();
        for r in self.0.read::<Row>().filter(|r| !want.is_empty() && want.contains(&r.key())) {
            match rows.get_mut(&r.key()) {
                Some(x) => x.join(r),
                None => drop(rows.insert(r.key(), r)),
            }
        }
        let data: Vec<Value> = keys.iter().filter_map(|k| rows.get(k)).map(|r| r.show(st)).collect();
        Ok(json!({"data": data, "page": q.page, "page_size": q.size, "total_records": total, "total_pages": pages}))
    }
}

struct Query {
    page: usize,
    size: usize,
    user: String,
    reporter: String,
    source: String,
    destination: String,
    proto: Option<u8>,
    kind: String,
    routed: Option<bool>,
    ours: Option<bool>,
    /// 不可能有结果的条件。
    never: bool,
    search: String,
    /// 邮箱里有要找的文字的用户。
    users: HashSet<String>,
    from: Option<Time>,
    to: Option<Time>,
}
impl Query {
    fn new(req: &Request, st: &State) -> Result<Query> {
        let arg = |k: &str| req.arg(k).filter(|v| !v.is_empty());
        let odd = |k: &str| Fail::invalid(format!("参数 {k} 不对。"));
        let number = |k: &str, or: usize, most: usize| match arg(k).map(str::parse::<usize>) {
            None => Ok(or),
            Some(Ok(n)) if n >= 1 => Ok(n.min(most)),
            _ => Err(odd(k)),
        };
        let time = |k: &str| arg(k).map(|v| Time::parse(v).ok_or_else(|| odd(k))).transpose();
        let one = |k: &str, of: &[&str]| match arg(k) {
            Some(v) if of.contains(&v) => Ok(v.to_string()),
            None => Ok(String::new()),
            _ => Err(odd(k)),
        };
        let text = |k: &str| arg(k).unwrap_or("").to_string();
        let search = text("search").to_lowercase();
        let (way, side) = (one("connection_type", &["P2P", "ROUTED"])?, one("direction", &["INGRESS", "EGRESS", "DIRECTION_UNKNOWN"])?);
        Ok(Query {
            page: number("page", 1, usize::MAX)?,
            size: number("page_size", 1000, PAGE)?,
            user: text("user_id"),
            reporter: text("reporter_id"),
            source: text("source_id"),
            destination: text("destination_id"),
            proto: arg("protocol").map(|v| v.parse().map_err(|_| odd("protocol"))).transpose()?,
            kind: one("type", &["TYPE_UNKNOWN", "TYPE_START", "TYPE_END", "TYPE_DROP"])?,
            routed: (!way.is_empty()).then_some(way == "ROUTED"),
            ours: (!side.is_empty()).then_some(side == "EGRESS"),
            never: side == "DIRECTION_UNKNOWN",
            users: st.users.iter().filter(|u| !search.is_empty() && u.1.email.to_lowercase().contains(&search)).map(|u| u.0.clone()).collect(),
            search,
            from: time("start_date")?,
            to: time("end_date")?,
        })
    }
    fn takes(&self, r: &Row) -> bool {
        let same = |want: &str, x: &str| want.is_empty() || want == x;
        let found = |e: &End| e.name.to_lowercase().contains(&self.search) || e.at.contains(&self.search) || e.dns.to_lowercase().contains(&self.search);
        !self.never
            && same(&self.user, &r.user)
            && (self.reporter.is_empty() || self.reporter == r.by.to_string())
            && same(&self.source, &r.from.id)
            && same(&self.destination, &r.to.id)
            && self.proto.is_none_or(|p| p == r.proto)
            && self.routed.is_none_or(|x| x == r.routed())
            && self.ours.is_none_or(|x| x == r.ours)
            && match self.kind.as_str() {
                "" => true,
                "TYPE_START" => r.start,
                "TYPE_END" => r.end,
                "TYPE_DROP" => r.drops > 0,
                _ => false,
            }
            && self.from.is_none_or(|t| r.since >= t)
            && self.to.is_none_or(|t| r.since <= t)
            && (self.search.is_empty() || found(&r.from) || found(&r.to) || self.users.contains(&r.user))
    }
}
