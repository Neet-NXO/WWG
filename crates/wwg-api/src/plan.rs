//! 把组、策略、内网、路由、出口、DNS 算成每台设备的视图。
//!
//! 先把整份状态整理一遍（[`Plan::new`]），再按需要逐台取（[`Plan::view`]），不缓存各台的结果：
//! 一万台设备的视图加起来可能很大，而算一台只要几十微秒。

use crate::model::*;
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use wwg_base::Prefix;
use wwg_control::proof::Prove;
use wwg_control::view::{self, Dns, Exit, Forward, LOOK, Log, Proto, Reach, Servers, Table, Target, View, Who};
use wwg_crypto::NodeId;

/// 成员的集合。
#[derive(Clone, Debug, Default, PartialEq)]
struct Set {
    bits: Vec<u64>,
    /// 来自 All 组：以后新加入的成员也算在内，不必等下一份视图。
    all: bool,
}
impl Set {
    fn has(&self, i: usize) -> bool {
        self.bits.get(i / 64).is_some_and(|w| w >> (i % 64) & 1 == 1)
    }
    fn add(&mut self, i: usize) {
        if self.bits.len() <= i / 64 {
            self.bits.resize(i / 64 + 1, 0);
        }
        self.bits[i / 64] |= 1 << (i % 64);
    }
    fn remove(&mut self, i: usize) {
        if let Some(w) = self.bits.get_mut(i / 64) {
            *w &= !(1 << (i % 64));
        }
    }
    fn merge(&mut self, o: &Set) {
        if self.bits.len() < o.bits.len() {
            self.bits.resize(o.bits.len(), 0);
        }
        self.bits.iter_mut().zip(&o.bits).for_each(|(a, b)| *a |= b);
        self.all |= o.all;
    }
    fn overlap(&self, o: &Set) -> Set {
        Set { bits: self.bits.iter().zip(&o.bits).map(|(a, b)| a & b).collect(), all: self.all && o.all }
    }
    fn iter(&self) -> impl Iterator<Item = usize> {
        self.bits.iter().enumerate().flat_map(|(i, w)| (0..64).filter(move |b| w >> b & 1 == 1).map(move |b| i * 64 + b))
    }
    fn empty(&self) -> bool {
        self.bits.iter().all(|w| *w == 0)
    }
}

/// 策略里的一条规则，来源已经展开。
#[derive(Clone)]
struct Flow {
    from: Set,
    proto: Proto,
    ports: Vec<(u16, u16)>,
    deny: bool,
}
impl Flow {
    fn any(from: Set) -> Flow {
        Flow { from, proto: Proto::All, ports: vec![], deny: false }
    }
}
/// 设备之间的规则。
struct Pair {
    flow: Flow,
    to: Set,
    both: bool,
}
/// 经某些设备转发的一个去处，来自内网资源、路由或出口。
struct Place {
    id: String,
    name: String,
    to: Target,
    /// 设备、优先级、是否伪装来源；按优先级排好。
    via: Vec<(usize, u32, bool)>,
    /// 各台转发设备的同一套规则。
    flows: Vec<Flow>,
    keep: bool,
    auto: bool,
    /// 这个去处的使用者。
    users: Set,
}
struct Lane {
    users: Set,
    table: Table,
}

pub struct Plan {
    ids: Vec<NodeId>,
    at: HashMap<NodeId, usize>,
    /// 能参与通信的。
    live: Set,
    pairs: Vec<Pair>,
    places: Vec<Place>,
    lanes: Vec<Lane>,
    domain: String,
    unmanaged: Set,
    servers: Vec<(Set, Servers)>,
    zones: Vec<(Set, view::Zone)>,
    ipv6: Set,
    /// 要记录流量的，以及要不要统计大小。
    logged: Vec<bool>,
    sizes: bool,
    /// 各设备要看哪些程序是不是在运行。
    looks: HashMap<usize, Vec<String>>,
    /// 有证书检查的策略里，来源设备要出示哪些 CA 签发的证书。
    asks: HashMap<usize, Vec<String>>,
    labels: BTreeMap<String, Vec<usize>>,
}

impl Plan {
    pub fn new(st: &State) -> Plan {
        let (ids, at, live) = index(st);
        let build = Build { st, ids: &ids, at: &at, live: &live };
        let (pairs, by_resource, by_group) = build.policies();
        let mut places = build.networks(&by_resource);
        places.extend(build.routes(&by_group));
        places.extend(build.exits(&by_resource));
        let lanes = build.lanes(&mut places);
        let servers = st.nameservers.values().filter(|n| n.enabled);
        let servers = servers.map(|n| {
            let at = n.nameservers.iter().map(|s| (s.ip, s.port)).collect();
            (build.groups(&n.groups), Servers { at, domains: n.domains.clone(), search: n.search_domains_enabled })
        });
        let zones = st.zones.values().filter(|z| z.enabled).map(|z| {
            let records = z.records.values().map(|r| (r.name.clone(), r.kind, r.content.clone(), r.ttl)).collect();
            (build.groups(&z.distribution_groups), view::Zone { domain: z.domain.clone(), search: z.enable_search_domain, records })
        });
        Plan {
            servers: servers.collect(),
            zones: zones.collect(),
            unmanaged: build.groups(&st.dns.disabled_management_groups),
            ipv6: build.groups(&st.settings.ipv6_enabled_groups),
            domain: st.settings.dns_domain.clone(),
            looks: build.looks(),
            asks: build.asks(),
            labels: build.labels(),
            logged: st.peers.keys().map(|id| st.logs(id)).collect(),
            sizes: st.settings.extra.network_traffic_packet_counter_enabled,
            pairs,
            places,
            lanes,
            live,
            at,
            ids,
        }
    }

    fn who(&self, s: &Set) -> Who {
        if s.all {
            Who::AllBut((0..self.ids.len()).filter(|i| !s.has(*i)).map(|i| self.ids[i]).collect())
        } else {
            Who::Only(s.iter().map(|i| self.ids[i]).collect())
        }
    }
    /// 与第 i 台设备之间需要建立连接的成员。两边算出来总是一致的。
    fn seen(&self, i: usize) -> Set {
        let mut s = Set::default();
        if !self.live.has(i) {
            return s;
        }
        for p in self.pairs.iter().filter(|p| !p.flow.deny) {
            if p.flow.from.has(i) {
                s.merge(&p.to);
            }
            if p.to.has(i) {
                s.merge(&p.flow.from);
            }
        }
        for p in &self.places {
            if p.users.has(i) {
                p.via.iter().for_each(|v| s.add(v.0));
            }
            if p.via.iter().any(|v| v.0 == i) {
                s.merge(&p.users);
            }
        }
        s.remove(i);
        s
    }
    /// 这台设备要出示哪些 CA 签发的证书。
    pub fn asked(&self, id: &NodeId) -> &[String] {
        self.at.get(id).and_then(|i| self.asks.get(i)).map_or(&[], Vec::as_slice)
    }
    /// 某台设备能连接的成员。
    pub fn accessible(&self, id: &NodeId) -> Vec<NodeId> {
        self.at.get(id).map(|i| self.seen(*i).iter().map(|x| self.ids[x]).collect()).unwrap_or_default()
    }
    pub fn accessible_count(&self, id: &NodeId) -> usize {
        self.at.get(id).map_or(0, |i| self.seen(*i).bits.iter().map(|w| w.count_ones() as usize).sum())
    }

    pub fn view(&self, id: &NodeId) -> View {
        let Some(&i) = self.at.get(id).filter(|i| self.live.has(**i)) else { return View::closed() };
        let seen = self.without(self.seen(i), i);
        let mut v = View { peers: self.who(&seen), ipv6: self.ipv6.has(i), remote_test: true, ..View::closed() };
        v.look = self.looks.get(&i).cloned().unwrap_or_default();
        v.prove = self.asks.get(&i).map(|cas| Prove { nonce: [0; 32], cas: cas.clone() });
        let shared = self.labels.iter().map(|(l, all)| (l.clone(), all.iter().filter(|x| **x == i || seen.has(**x)).map(|x| self.ids[*x]).collect::<Vec<_>>()));
        v.labels = shared.filter(|l| !l.1.is_empty()).collect();
        v.log = self.logged[i].then_some(Log { sizes: self.sizes });
        let rule = |f: &Flow, from: &Set, to: Target| view::Rule { from: self.who(from), to, proto: f.proto, ports: f.ports.clone(), deny: f.deny };
        for p in &self.pairs {
            if p.to.has(i) {
                v.rules.push(rule(&p.flow, &p.flow.from, Target::Me));
            }
            if p.both && p.flow.from.has(i) && !(p.to.has(i) && p.to == p.flow.from) {
                v.rules.push(rule(&p.flow, &p.to, Target::Me));
            }
        }
        for p in &self.places {
            let serving = p.via.iter().find(|x| x.0 == i);
            if let Some(&(_, _, masquerade)) = serving {
                v.forward.push(Forward { to: p.to.clone(), masquerade });
                v.rules.extend(p.flows.iter().map(|f| rule(f, &f.from, p.to.clone())));
            } else if p.users.has(i) && !p.via.is_empty() && !p.id.starts_with(LANE) {
                let via = p.via.iter().map(|x| (self.ids[x.0], x.1)).collect();
                let (id, name) = (p.id.clone(), p.name.clone());
                if p.to == Target::Internet {
                    v.exits.push(Exit { id, name, via, global: true, auto: p.auto });
                } else {
                    v.reach.push(Reach { id, name, to: p.to.clone(), via, keep: p.keep });
                }
            }
        }
        for l in self.lanes.iter().filter(|l| l.users.has(i)) {
            // 路由表用到的出口，策略不一定允许这台设备拿来当全局出口。
            if let Some(x) = &l.table.via {
                let Some(p) = self.places.iter().find(|p| p.to == Target::Internet && p.id == *x) else { continue };
                if p.via.is_empty() || p.via.iter().any(|x| x.0 == i) {
                    continue;
                }
                if !v.exits.iter().any(|e| e.id == *x) {
                    let via = p.via.iter().map(|x| (self.ids[x.0], x.1)).collect();
                    v.exits.push(Exit { id: p.id.clone(), name: p.name.clone(), via, global: false, auto: false });
                }
            }
            v.table.push(l.table.clone());
        }
        // 拒绝的在前，设备照顺序核对即可。
        v.rules.sort_by_key(|r| !r.deny);
        v.dns = Dns {
            managed: !self.unmanaged.has(i),
            domain: self.domain.clone(),
            servers: self.servers.iter().filter(|s| s.0.has(i)).map(|s| s.1.clone()).collect(),
            zones: self.zones.iter().filter(|z| z.0.has(i)).map(|z| z.1.clone()).collect(),
        };
        v
    }
    /// `AllBut` 里不必提自己。
    fn without(&self, mut s: Set, i: usize) -> Set {
        if s.all {
            s.add(i);
        }
        s
    }
}

/// 策略里的一条规则，整理之后。
struct Ruled<'a> {
    policy: (&'a String, &'a String),
    flow: Flow,
    to: Set,
    /// 目的里的内网资源、出口。
    keys: Vec<&'a String>,
    groups: &'a [String],
    both: bool,
}
/// 一条连接是依据哪条策略放行或者拦下的。
pub struct Reasons {
    at: HashMap<NodeId, usize>,
    rules: Vec<Reason>,
}
struct Reason {
    policy: (String, String),
    pair: Pair,
    keys: Vec<String>,
}
impl Reasons {
    pub fn new(st: &State) -> Reasons {
        let (ids, at, live) = index(st);
        let build = Build { st, ids: &ids, at: &at, live: &live };
        let rules = build.rules().into_iter().map(|r| Reason {
            policy: (r.policy.0.clone(), r.policy.1.clone()),
            pair: Pair { flow: r.flow, to: r.to, both: r.both },
            keys: r.keys.into_iter().cloned().collect(),
        });
        let mut rules: Vec<Reason> = rules.collect();
        rules.sort_by_key(|r| !r.pair.flow.deny);
        Reasons { at, rules }
    }
    /// `to` 是接收的设备；去往它后面的内网时，`resource` 是那项资源的编号。
    pub fn find(&self, from: &NodeId, to: &NodeId, resource: Option<&str>, proto: u8, port: u16, denied: bool) -> Option<(String, String)> {
        let (from, to) = (*self.at.get(from)?, *self.at.get(to)?);
        let hit = |r: &&Reason| {
            let f = &r.pair.flow;
            let kind = match f.proto {
                Proto::All => true,
                Proto::Tcp => proto == 6,
                Proto::Udp => proto == 17,
                Proto::Icmp => proto == 1 || proto == 58,
            };
            let ends = match resource {
                Some(id) => f.from.has(from) && r.keys.iter().any(|k| k == id),
                None => f.from.has(from) && r.pair.to.has(to) || r.pair.both && f.from.has(to) && r.pair.to.has(from),
            };
            f.deny == denied && kind && ends && (f.ports.is_empty() || f.ports.iter().any(|p| (p.0..=p.1).contains(&port)))
        };
        self.rules.iter().find(hit).map(|r| r.policy.clone())
    }
}

/// 每台设备的次序，和能参与通信的。
fn index(st: &State) -> (Vec<NodeId>, HashMap<NodeId, usize>, Set) {
    let ids: Vec<NodeId> = st.peers.keys().copied().collect();
    let at: HashMap<NodeId, usize> = ids.iter().enumerate().map(|(i, id)| (*id, i)).collect();
    let mut live = Set { all: true, ..Default::default() };
    for (i, p) in st.peers.values().enumerate() {
        let blocked = st.users.get(&p.user).is_some_and(|u| u.blocked);
        if !p.held && !p.expired && !blocked {
            live.add(i);
        }
    }
    (ids, at, live)
}

type ByKey = HashMap<String, Vec<Flow>>;
struct Build<'a> {
    st: &'a State,
    ids: &'a [NodeId],
    at: &'a HashMap<NodeId, usize>,
    live: &'a Set,
}
impl<'a> Build<'a> {
    fn group(&self, id: &str) -> Set {
        match self.st.groups.get(id) {
            Some(g) if g.name == ALL => self.live.clone(),
            Some(g) => self.peers(g.peers.iter()),
            None => Set::default(),
        }
    }
    fn groups(&self, ids: &[String]) -> Set {
        let mut s = Set::default();
        ids.iter().for_each(|g| s.merge(&self.group(g)));
        s
    }
    fn peers<'b>(&self, ids: impl Iterator<Item = &'b NodeId>) -> Set {
        let mut s = Set::default();
        ids.filter_map(|p| self.at.get(p)).filter(|i| self.live.has(**i)).for_each(|i| s.add(*i));
        s
    }
    fn single(&self, r: &Option<Resource>) -> Set {
        let id = r.as_ref().filter(|r| r.kind == Kind::Peer).and_then(|r| r.id.parse().ok());
        self.peers(id.iter())
    }

    /// 启用着的每条规则。
    fn rules(&self) -> Vec<Ruled<'_>> {
        let mut out = vec![];
        for (id, p) in self.st.policies.iter().filter(|p| p.1.enabled) {
            let checks: Vec<_> = p.source_posture_checks.iter().map(|c| self.st.posture_checks.get(c)).collect();
            for r in p.rules.iter().filter(|r| r.enabled) {
                let proto = match r.protocol {
                    Protocol::All => Proto::All,
                    Protocol::Tcp => Proto::Tcp,
                    Protocol::Udp => Proto::Udp,
                    Protocol::Icmp => Proto::Icmp,
                    Protocol::Ssh => continue, // 没有内置 SSH，建策略时就会拒绝
                };
                let mut from = self.groups(&r.sources);
                from.merge(&self.single(&r.source));
                let deny = r.action == Action::Drop;
                if !checks.is_empty() && !deny {
                    // 检查项找不到了，也按不合格算。
                    let fails = |i: &usize| checks.iter().any(|c| !c.is_some_and(|c| c.checks.pass(&self.st.peers[&self.ids[*i]])));
                    let out: Vec<usize> = from.iter().filter(fails).collect();
                    out.into_iter().for_each(|i| from.remove(i));
                    from.all = false; // 新加入的要先查过才算
                }
                let single = r.ports.iter().filter_map(|p| p.parse().ok()).map(|p| (p, p));
                let ports = single.chain(r.port_ranges.iter().map(|p| (p.start, p.end))).collect();
                let mut to = self.groups(&r.destinations);
                to.merge(&self.single(&r.destination));
                let resources = r.destinations.iter().filter_map(|g| self.st.groups.get(g)).flat_map(|g| &g.resources).chain(&r.destination);
                let mut keys: Vec<&String> = resources.filter(|x| x.kind != Kind::Peer).map(|x| &x.id).collect();
                keys.sort();
                keys.dedup();
                out.push(Ruled { policy: (id, &p.name), flow: Flow { from, proto, ports, deny }, to, keys, groups: &r.destinations, both: r.bidirectional });
            }
        }
        out
    }
    /// 进程检查：来源设备要告诉控制台这些程序有没有在运行。
    fn looks(&self) -> HashMap<usize, Vec<String>> {
        let programs = |c: &'a Checks| c.process_check.iter().flat_map(|c| &c.processes).collect();
        let path = |i: usize, x: &&Program| Os::of(&self.st.peers[&self.ids[i]].info.os).path(x).cloned();
        let mut out = self.checked(programs, path);
        out.values_mut().for_each(|v| v.truncate(LOOK));
        out
    }
    /// 每台设备要出示哪些 CA 签发的证书。
    fn asks(&self) -> HashMap<usize, Vec<String>> {
        let cas = |c: &'a Checks| c.certificate_check.iter().flat_map(|c| &c.ca_certificates).collect();
        let mut out = self.checked(cas, |_, x| Some(x.to_string()));
        out.values_mut().for_each(|v| v.truncate(ASK));
        out
    }
    /// 策略的来源设备各自要查哪些：`list` 取出一项检查里的内容，`mine` 换成这台设备的。
    fn checked<T>(&self, list: impl Fn(&'a Checks) -> Vec<T>, mine: impl Fn(usize, &T) -> Option<String>) -> HashMap<usize, Vec<String>> {
        let mut out: HashMap<usize, Vec<String>> = HashMap::new();
        for p in self.st.policies.values().filter(|p| p.enabled) {
            let checks = p.source_posture_checks.iter().filter_map(|c| self.st.posture_checks.get(c));
            let all: Vec<T> = checks.flat_map(|c| list(&c.checks)).collect();
            if all.is_empty() {
                continue;
            }
            for r in p.rules.iter().filter(|r| r.enabled && r.action == Action::Accept) {
                let mut from = self.groups(&r.sources);
                from.merge(&self.single(&r.source));
                for i in (0..self.ids.len()).filter(|i| from.has(*i)) {
                    out.entry(i).or_default().extend(all.iter().filter_map(|x| mine(i, x)));
                }
            }
        }
        for v in out.values_mut() {
            v.sort();
            v.dedup();
        }
        out
    }
    fn labels(&self) -> BTreeMap<String, Vec<usize>> {
        let mut out: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for i in (0..self.ids.len()).filter(|i| self.live.has(*i)) {
            self.st.peers[&self.ids[i]].labels().iter().for_each(|l| out.entry(l.clone()).or_default().push(i));
        }
        out
    }
    /// 设备之间的规则；按资源和按目的组整理的规则。
    fn policies(&self) -> (Vec<Pair>, ByKey, ByKey) {
        let (mut pairs, mut by_resource, mut by_group) = (vec![], ByKey::new(), ByKey::new());
        for Ruled { flow, to, keys, groups, both, .. } in self.rules() {
            keys.into_iter().for_each(|k| by_resource.entry(k.clone()).or_default().push(flow.clone()));
            groups.iter().for_each(|g| by_group.entry(g.clone()).or_default().push(flow.clone()));
            if !flow.from.empty() && !to.empty() {
                pairs.push(Pair { flow, to, both });
            }
        }
        (pairs, by_resource, by_group)
    }

    fn via(&self, one: &Option<NodeId>, many: &Option<Vec<String>>, metric: u32, masquerade: bool) -> Vec<(usize, u32, bool)> {
        let mut s = self.peers(one.iter());
        s.merge(&self.groups(many.as_deref().unwrap_or_default()));
        s.iter().map(|i| (i, metric, masquerade)).collect()
    }
    fn networks(&self, rules: &ByKey) -> Vec<Place> {
        let mut out = vec![];
        for n in self.st.networks.values() {
            let routers = n.routers.values().filter(|r| r.enabled);
            let via = best(routers.flat_map(|r| self.via(&r.peer, &r.peer_groups, r.metric, r.masquerade)).collect());
            for (id, r) in n.resources.iter().filter(|r| r.1.enabled) {
                let Some((_, to)) = place(&r.address) else { continue };
                let flows = rules.get(id).cloned().unwrap_or_default();
                out.push(self.place(id, &r.name, to, via.clone(), flows));
            }
        }
        out
    }
    fn place(&self, id: &str, name: &str, to: Target, via: Vec<(usize, u32, bool)>, flows: Vec<Flow>) -> Place {
        let mut users = Set::default();
        flows.iter().filter(|f| !f.deny).for_each(|f| users.merge(&f.from));
        if via.is_empty() {
            users = Set::default();
        }
        Place { id: id.into(), name: name.into(), to, via, flows, keep: false, auto: false, users }
    }

    /// 旧式路由。同名同网段的几条互为备份，合成一个去处；分发给不同的组时各算各的。
    fn routes(&self, by_group: &ByKey) -> Vec<Place> {
        let mut out: BTreeMap<_, Place> = BTreeMap::new();
        for (id, r) in self.st.routes.iter().filter(|r| r.1.enabled) {
            let to = match (&r.network, &r.domains) {
                (Some(p), _) if p.is_default() => Target::Internet,
                (Some(p), _) => Target::Net(*p),
                (_, Some(d)) => Target::Domains(d.clone()),
                _ => continue,
            };
            let clients = self.groups(&r.groups);
            let limits = r.access_control_groups.as_deref().unwrap_or_default();
            let flows = if limits.is_empty() {
                vec![Flow::any(clients)]
            } else {
                let rules = limits.iter().filter_map(|g| by_group.get(g)).flatten();
                rules.map(|f| Flow { from: f.from.overlap(&clients), ..f.clone() }).filter(|f| !f.from.empty()).collect()
            };
            let mut groups = r.groups.clone();
            groups.sort();
            let mut limits = limits.to_vec();
            limits.sort();
            let new = self.place(id, &r.network_id, to.clone(), self.via(&r.peer, &r.peer_groups, r.metric, r.masquerade), flows);
            match out.entry((r.network_id.clone(), to, groups, limits)) {
                std::collections::btree_map::Entry::Vacant(e) => {
                    e.insert(Place { keep: r.keep_route, auto: !r.skip_auto_apply, ..new });
                }
                std::collections::btree_map::Entry::Occupied(mut e) => {
                    let p = e.get_mut();
                    p.via = best(std::mem::take(&mut p.via).into_iter().chain(new.via).collect());
                    p.users.merge(&new.users);
                    p.keep |= r.keep_route;
                    p.auto &= !r.skip_auto_apply;
                }
            }
        }
        out.into_values().collect()
    }

    fn exits(&self, rules: &ByKey) -> Vec<Place> {
        let on = self.st.exit_nodes.iter().filter(|x| x.1.enabled);
        on.map(|(id, x)| {
            let peers = x.peers.iter().filter(|p| p.enabled);
            let via = best(peers.flat_map(|p| self.via(&Some(p.peer_id), &None, p.metric, true)).collect());
            let flows = rules.get(id).cloned().unwrap_or_default();
            Place { auto: x.auto_apply, ..self.place(id, &x.name, Target::Internet, via, flows) }
        })
        .collect()
    }
    /// 出口路由表。写明了“这些组经这个出口去这些网段”，就等于准许，但只限这些网段：
    /// 为此给出口设备加上单独的去处，让它放行，也让两边互相看得到。
    fn lanes(&self, places: &mut Vec<Place>) -> Vec<Lane> {
        let mut out = vec![];
        for (id, r) in self.st.exit_routes.iter().filter(|r| r.1.enabled) {
            let users = self.groups(&r.groups);
            if r.via != DIRECT {
                let Some(via) = places.iter().find(|p| p.id == r.via && p.to == Target::Internet).map(|p| p.via.clone()) else { continue };
                for n in &r.networks {
                    // 编号带上前缀，免得与资源混在一起；设备自己走的是路由表，不会看到它。
                    let mut p = self.place(&format!("{LANE}{id}"), &r.name, Target::Net(*n), via.clone(), vec![Flow::any(users.clone())]);
                    p.via.iter_mut().for_each(|v| v.2 = true);
                    places.push(p);
                }
            }
            let via = (r.via != DIRECT).then(|| r.via.clone());
            out.push(Lane { users, table: Table { nets: r.networks.clone(), via } });
        }
        out
    }
}
/// 一台设备最多问它这么多个 CA。
const ASK: usize = 30;
const LANE: &str = "table:";

/// 同一台设备重复出现时取优先级最高的一次，再按优先级排好。
fn best(mut v: Vec<(usize, u32, bool)>) -> Vec<(usize, u32, bool)> {
    v.sort_by_key(|x| (x.0, x.1));
    v.dedup_by_key(|x| x.0);
    v.sort_by_key(|x| x.1);
    v
}

/// 资源地址的种类：单个地址、网段或域名。
pub fn place(address: &str) -> Option<(Kind, Target)> {
    if let Ok(p) = address.parse::<Prefix>() {
        let whole = if p.addr.is_ipv4() { 32 } else { 128 };
        return Some((if p.len == whole { Kind::Host } else { Kind::Subnet }, Target::Net(p)));
    }
    domain(address, true).then(|| (Kind::Domain, Target::Domains(vec![address.to_ascii_lowercase()])))
}
/// 是不是合法的域名，至少两段。`star` 表示可以用 `*.` 开头。
pub fn domain(s: &str, star: bool) -> bool {
    let s = if star { s.strip_prefix("*.").unwrap_or(s) } else { s };
    let label = |l: &str| {
        (1..=63).contains(&l.len()) && l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_') && !l.starts_with('-') && !l.ends_with('-')
    };
    s.len() <= 253 && s.contains('.') && s.split('.').all(label) && s.parse::<IpAddr>().is_err() && !s.bytes().all(|c| c.is_ascii_digit() || c == b'.')
}

impl Checks {
    /// 设备没有报告、因而无从判断的，一律算不合格。
    pub fn pass(&self, p: &Peer) -> bool {
        let (i, os) = (&p.info, Os::of(&p.info.os));
        let version = |min: &str, have: &str| matches!((numbers(min), numbers(have)), (Some(a), Some(b)) if b >= a);
        let system = |c: &OsVersions| {
            let kernel = |c: &Option<MinKernel>| c.as_ref().is_some_and(|c| version(&c.min_kernel_version, &i.kernel));
            let release = |c: &Option<MinVersion>| c.as_ref().is_some_and(|c| version(&c.min_version, &i.os));
            match os {
                Os::Android => release(&c.android),
                Os::Darwin => release(&c.darwin),
                Os::Ios => release(&c.ios),
                Os::Windows => kernel(&c.windows),
                Os::Linux => kernel(&c.linux),
            }
        };
        let ranges = |c: &Ranges| {
            let addrs: Vec<IpAddr> = i.nics.iter().filter_map(|n| n.0.split('/').next()?.parse().ok()).collect();
            let hit = addrs.iter().any(|a| c.ranges.iter().any(|r| r.contains(*a)));
            !addrs.is_empty() && hit == (c.action == Allow::Allow)
        };
        let spots = |c: &Spots| {
            let (at, mut here) = (&p.place, c.locations.iter().filter(|l| l.country_code == p.place.country).peekable());
            let listed = here.peek().is_some();
            let hit = here.any(|l| l.city_name.is_empty() || l.city_name == at.city);
            // 只知道国家，而检查里写的是这个国家的城市：可能在，也可能不在。
            let unsure = at.country.is_empty() || listed && !hit && at.city.is_empty();
            !unsure && hit == (c.action == Allow::Allow)
        };
        self.nb_version_check.as_ref().is_none_or(|c| version(&c.min_version, &i.version))
            && self.os_version_check.as_ref().is_none_or(system)
            && self.peer_network_range_check.as_ref().is_none_or(ranges)
            && self.geo_location_check.as_ref().is_none_or(spots)
            && self.process_check.as_ref().is_none_or(|c| c.processes.iter().all(|x| os.path(x).is_some_and(|x| i.running.contains(x))))
            && self.certificate_check.as_ref().is_none_or(|c| c.ca_certificates.iter().any(|x| p.certs.contains_key(&crate::certs::name(x))))
    }
}
#[derive(Clone, Copy)]
enum Os {
    Android,
    Darwin,
    Ios,
    Windows,
    Linux,
}
impl Os {
    fn of(name: &str) -> Os {
        let s = name.to_ascii_lowercase();
        let any = |a: &[&str]| a.iter().any(|x| s.contains(x));
        match () {
            _ if any(&["android"]) => Os::Android,
            _ if any(&["darwin", "macos"]) => Os::Darwin,
            _ if any(&["ios"]) => Os::Ios,
            _ if any(&["windows"]) => Os::Windows,
            // 各发行版报的是自己的名称，剩下的都当 Linux。
            _ => Os::Linux,
        }
    }
    /// 没有写这个系统里的路径时，无从判断。
    fn path(self, x: &Program) -> Option<&String> {
        let p = match self {
            Os::Linux => &x.linux_path,
            Os::Darwin => &x.mac_path,
            Os::Windows => &x.windows_path,
            Os::Android | Os::Ios => return None,
        };
        (!p.is_empty()).then_some(p)
    }
}
/// 第一段像版本号的内容，例如 "Darwin 13.2.1"、"6.8.0-45-generic"。末尾的零不影响比较。
pub fn numbers(s: &str) -> Option<Vec<u32>> {
    let s = &s[s.find(|c: char| c.is_ascii_digit())?..];
    let end = s.find(|c: char| !c.is_ascii_digit() && c != '.').unwrap_or(s.len());
    let mut v: Vec<u32> = s[..end].split('.').filter(|x| !x.is_empty()).map(|x| x.parse().ok()).collect::<Option<_>>()?;
    while v.last() == Some(&0) {
        v.pop();
    }
    Some(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::tests::blank;
    use serde_json::{Value, json};

    fn id(n: u8) -> NodeId {
        NodeId([n; 32])
    }
    fn ids(v: &[u8]) -> Vec<NodeId> {
        v.iter().map(|n| id(*n)).collect()
    }
    /// 设备 1 到 `n`，组 all、a（1、2）、b（3、4）、r（5），其余由 `more` 给出。
    fn state(n: u8, more: Value) -> State {
        let mut v = serde_json::to_value(blank()).unwrap();
        v["groups"] = json!({
            "all": {"name": "All"},
            "a": {"name": "a", "peers": ids(&[1, 2])},
            "b": {"name": "b", "peers": ids(&[3, 4])},
            "r": {"name": "r", "peers": ids(&[5])},
        });
        v["peers"] = (1..=n)
            .map(|i| (id(i).to_string(), json!({"info": {"os": "linux", "kernel": format!("6.{i}.0-9"), "version": "0.1.0"}})))
            .collect::<serde_json::Map<_, _>>()
            .into();
        for (k, x) in more.as_object().unwrap() {
            match (v[k].as_object_mut(), x) {
                (Some(o), Value::Object(x)) if !o.is_empty() => o.extend(x.clone()),
                _ => v[k] = x.clone(),
            }
        }
        serde_json::from_value(v).unwrap()
    }
    fn rule(more: Value) -> Value {
        let mut v = json!({"name": "", "enabled": true, "action": "accept", "protocol": "all"});
        v.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        v
    }
    fn policy(rules: Vec<Value>) -> Value {
        json!({"name": "", "enabled": true, "rules": rules.into_iter().map(rule).collect::<Vec<_>>()})
    }
    /// 设备 `to` 是否接受 `from` 发起的连接：照设备应当执行的方式核对。
    fn may(p: &Plan, from: u8, to: u8, target: &Target, proto: Proto, port: u16) -> bool {
        let v = p.view(&id(to));
        let hit = |r: &&view::Rule| {
            r.from.has(&id(from))
                && r.to == *target
                && (r.proto == Proto::All || r.proto == proto)
                && (r.ports.is_empty() || r.ports.iter().any(|x| (x.0..=x.1).contains(&port)))
        };
        v.peers.has(&id(from)) && v.rules.iter().find(hit).is_some_and(|r| !r.deny)
    }
    fn tcp(p: &Plan, from: u8, to: u8, port: u16) -> bool {
        may(p, from, to, &Target::Me, Proto::Tcp, port)
    }
    /// 甲看得到乙，乙就一定看得到甲。
    fn mutual(p: &Plan, n: u8) {
        for a in 1..=n {
            for b in (1..=n).filter(|b| *b != a) {
                assert_eq!(p.view(&id(a)).peers.has(&id(b)), p.view(&id(b)).peers.has(&id(a)), "{a} {b}");
            }
        }
    }

    #[test]
    fn default_policy_is_a_full_mesh_even_for_newcomers() {
        let st = state(5, json!({"policies": {"p": policy(vec![json!({"sources": ["all"], "destinations": ["all"], "bidirectional": true})])}}));
        let p = Plan::new(&st);
        let v = p.view(&id(1));
        assert_eq!((v.peers.clone(), v.rules.len(), p.accessible_count(&id(1))), (Who::AllBut(vec![]), 1, 4));
        assert!(v.peers.has(&id(99)) && tcp(&p, 2, 1, 80));
        assert!(p.view(&id(99)) == View::closed() && p.accessible(&id(99)).is_empty());
    }

    #[test]
    fn held_expired_and_blocked_devices_are_cut_off() {
        let mut st = state(5, json!({"policies": {"p": policy(vec![json!({"sources": ["all"], "destinations": ["all"], "bidirectional": true})])}}));
        st.peers.get_mut(&id(2)).unwrap().held = true;
        st.peers.get_mut(&id(3)).unwrap().expired = true;
        st.peers.get_mut(&id(4)).unwrap().user = "u".into();
        let u = json!({"email": "", "name": "", "role": "user", "auto_groups": [], "blocked": true, "created_at": "2026-01-01T00:00:00Z"});
        st.users.insert("u".into(), serde_json::from_value(u).unwrap());
        let p = Plan::new(&st);
        assert_eq!(p.view(&id(1)).peers, Who::AllBut(ids(&[2, 3, 4])));
        assert_eq!(p.accessible(&id(1)), ids(&[5]));
        for i in 2..=4 {
            assert_eq!(p.view(&id(i)), View::closed());
        }
    }

    #[test]
    fn one_way_ports_and_drops() {
        let st = state(
            5,
            json!({"policies": {
                "web": policy(vec![json!({"sources": ["a"], "destinations": ["b"], "protocol": "tcp", "ports": ["443"], "port_ranges": [{"start": 8000, "end": 8100}]})]),
                "no": policy(vec![json!({"sources": ["a"], "destinationResource": {"id": id(4).to_string(), "type": "peer"}, "protocol": "tcp", "ports": ["8001"], "action": "drop"})]),
                "off": policy(vec![json!({"sources": ["r"], "destinations": ["b"], "enabled": false})]),
                "alone": policy(vec![json!({"sources": ["r"], "destinations": ["a"], "action": "drop"})]),
                "both": policy(vec![json!({"sources": ["b"], "destinations": ["b"], "protocol": "udp", "bidirectional": true})]),
            }}),
        );
        let p = Plan::new(&st);
        mutual(&p, 5);
        assert!(tcp(&p, 1, 3, 443) && tcp(&p, 2, 4, 8000) && tcp(&p, 1, 3, 8001) && tcp(&p, 1, 4, 8100));
        assert!(!tcp(&p, 3, 1, 443), "单向的策略，对方不能发起");
        assert!(!tcp(&p, 1, 4, 8001), "拒绝先于允许");
        assert!(!tcp(&p, 1, 3, 80) && !may(&p, 1, 3, &Target::Me, Proto::Udp, 443));
        assert!(may(&p, 3, 4, &Target::Me, Proto::Udp, 9) && p.view(&id(3)).rules.iter().filter(|r| r.proto == Proto::Udp).count() == 1);
        assert_eq!(p.accessible(&id(1)), ids(&[3, 4]), "同组的彼此看不到");
        assert_eq!(p.view(&id(5)).peers, Who::Only(vec![]), "只有拒绝规则时不必相连");
    }

    #[test]
    fn resources_reach_only_those_allowed() {
        let res = |addr: &str| json!({"name": "x", "address": addr, "enabled": true});
        let st = state(
            6,
            json!({
                "networks": {"n": {"name": "机房",
                    "resources": {"db": res("10.0.0.5"), "lan": res("192.168.1.0/24"), "site": res("*.corp.example"), "none": res("10.9.0.0/16")},
                    "routers": {
                        "x": {"peer": id(5).to_string(), "metric": 200, "masquerade": true, "enabled": true},
                        "y": {"peer_groups": ["b"], "metric": 100, "enabled": true},
                        "z": {"peer": id(3).to_string(), "metric": 50, "enabled": true},
                        "off": {"peer": id(6).to_string(), "metric": 1, "enabled": false}}}},
                "groups": {"svc": {"name": "svc", "resources": [{"id": "lan", "type": "subnet"}, {"id": "site", "type": "domain"}]}},
                "policies": {
                    "db": policy(vec![json!({"sources": ["a"], "destinationResource": {"id": "db", "type": "host"}, "protocol": "tcp", "ports": ["5432"]})]),
                    "svc": policy(vec![json!({"sourceResource": {"id": id(1).to_string(), "type": "peer"}, "destinations": ["svc"]})]),
                },
            }),
        );
        let p = Plan::new(&st);
        mutual(&p, 6);
        let v = p.view(&id(1));
        let mut got: Vec<_> = v.reach.iter().map(|r| r.id.as_str()).collect();
        got.sort();
        assert_eq!(got, ["db", "lan", "site"]);
        assert_eq!(v.reach[0].via, [(id(3), 50), (id(4), 100), (id(5), 200)]);
        assert_eq!(p.view(&id(2)).reach.len(), 1);
        let db = Target::Net("10.0.0.5/32".parse().unwrap());
        assert!(may(&p, 2, 5, &db, Proto::Tcp, 5432) && !may(&p, 2, 5, &db, Proto::Tcp, 22) && !tcp(&p, 2, 5, 5432));
        assert!(may(&p, 1, 3, &Target::Domains(vec!["*.corp.example".into()]), Proto::Udp, 1));
        assert!(!may(&p, 2, 3, &Target::Net("192.168.1.0/24".parse().unwrap()), Proto::Udp, 1));
        assert!(!p.view(&id(5)).rules.iter().any(|r| r.to == Target::Net("10.9.0.0/16".parse().unwrap())), "没有策略的资源谁也到不了");
        assert_eq!(p.view(&id(6)), View { dns: p.view(&id(6)).dns, remote_test: true, ..View::closed() });
    }

    #[test]
    fn routes_back_each_other_up() {
        let route = |peer: u8, metric: u32, more: Value| {
            let mut v =
                json!({"network_id": "办公室", "enabled": true, "peer": id(peer).to_string(), "network": "10.1.0.0/16", "metric": metric, "groups": ["a"]});
            v.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
            v
        };
        let st = state(
            6,
            json!({
                "routes": {
                    "1": route(5, 100, json!({})),
                    "2": route(6, 10, json!({})),
                    "3": route(5, 10, json!({"network_id": "受限", "network": "10.2.0.0/16", "access_control_groups": ["r"]})),
                    "4": route(5, 10, json!({"network_id": "旧出口", "network": "0.0.0.0/0", "skip_auto_apply": true})),
                },
                "policies": {"p": policy(vec![json!({"sources": ["all"], "destinations": ["r"], "protocol": "tcp", "ports": ["80"]})])},
            }),
        );
        let p = Plan::new(&st);
        mutual(&p, 6);
        let v = p.view(&id(1));
        let office = v.reach.iter().find(|r| r.name == "办公室").unwrap();
        assert_eq!(office.via, [(id(6), 10), (id(5), 100)]);
        assert_eq!((v.reach.len(), v.exits.len(), v.exits[0].auto, v.exits[0].global), (2, 1, false, true));
        assert!(may(&p, 1, 5, &Target::Net("10.1.0.0/16".parse().unwrap()), Proto::Udp, 9));
        let limited = Target::Net("10.2.0.0/16".parse().unwrap());
        assert!(may(&p, 1, 5, &limited, Proto::Tcp, 80) && !may(&p, 1, 5, &limited, Proto::Tcp, 81));
        assert!(!may(&p, 3, 5, &limited, Proto::Tcp, 80), "不在分发组里");
        assert!(p.view(&id(3)).reach.is_empty());
    }

    #[test]
    fn exits_and_tables() {
        let exit = |peer: u8, auto: bool| json!({"name": "x", "enabled": true, "auto_apply": auto, "peers": [{"peer_id": id(peer).to_string(), "metric": 1, "enabled": true}]});
        let table = |via: &str, net: &str| json!({"name": "", "enabled": true, "networks": [net], "via": via, "groups": ["b"]});
        let st = state(
            6,
            json!({
                "exit_nodes": {"hk": exit(5, true), "us": exit(6, false)},
                "exit_routes": {"1": table("us", "203.0.113.0/24"), "2": table("direct", "198.51.100.0/24"), "3": table("gone", "192.0.2.0/24")},
                "policies": {"p": policy(vec![json!({"sources": ["a"], "destinationResource": {"id": "hk", "type": "exit_node"}})])},
            }),
        );
        let p = Plan::new(&st);
        mutual(&p, 6);
        let (a, b) = (p.view(&id(1)), p.view(&id(3)));
        assert_eq!((a.exits.len(), a.exits[0].id.as_str(), a.exits[0].auto, a.table.len()), (1, "hk", true, 0));
        assert_eq!((b.exits.len(), b.exits[0].id.as_str(), b.exits[0].global, b.table.len(), b.reach.len()), (1, "us", false, 2, 0));
        assert!(may(&p, 1, 5, &Target::Internet, Proto::Tcp, 443) && !tcp(&p, 1, 5, 443));
        assert!(!may(&p, 3, 6, &Target::Internet, Proto::Tcp, 443), "路由表只放行写明的网段");
        assert!(may(&p, 3, 6, &Target::Net("203.0.113.0/24".parse().unwrap()), Proto::Tcp, 443));
        assert!(p.view(&id(6)).forward.iter().all(|f| f.masquerade));
    }

    #[test]
    fn dns_by_group() {
        let st = state(
            4,
            json!({
                "nameservers": {"n": {"name": "", "enabled": true, "nameservers": [{"ip": "10.0.0.53", "port": 53}], "groups": ["a"], "domains": ["corp.example"], "search_domains_enabled": true}},
                "zones": {"z": {"name": "", "domain": "x.example", "distribution_groups": ["b"], "records": {"r": {"name": "www.x.example", "type": "A", "content": "10.0.0.1", "ttl": 60}}}},
                "dns": {"disabled_management_groups": ["b"]},
                "settings": {"ipv6_enabled_groups": ["a"]},
            }),
        );
        let p = Plan::new(&st);
        let (a, b) = (p.view(&id(1)), p.view(&id(3)));
        assert!(a.dns.managed && !b.dns.managed && a.ipv6 && !b.ipv6);
        assert_eq!((a.dns.servers.len(), a.dns.zones.len(), b.dns.servers.len(), b.dns.zones.len()), (1, 0, 0, 1));
    }

    #[test]
    fn posture() {
        let check = |v: Value| serde_json::from_value::<Checks>(v).unwrap();
        let i = |os: &str, kernel: &str| {
            let nics = vec![("10.1.2.3/24".into(), String::new())];
            Peer { info: Info { os: os.into(), kernel: kernel.into(), version: "0.2.10".into(), nics, ..Default::default() }, ..Default::default() }
        };
        let linux = i("Ubuntu 24.04", "6.8.0-45-generic");
        assert!(check(json!({"nb_version_check": {"min_version": "0.2.9"}})).pass(&linux));
        assert!(
            !check(json!({"nb_version_check": {"min_version": "0.3"}})).pass(&linux)
                && !check(json!({"nb_version_check": {"min_version": "0"}})).pass(&Peer::default())
        );
        let os = check(json!({"os_version_check": {"linux": {"min_kernel_version": "6.8"}, "darwin": {"min_version": "13.2"}}}));
        assert!(os.pass(&linux) && os.pass(&i("Darwin 13.2.1", "22")) && !os.pass(&i("Darwin 13.1", "22")) && !os.pass(&i("linux", "5.15")));
        assert!(!os.pass(&i("Windows 11", "10.0.22631")), "没有列出的系统不放行");
        let nets = |a: &str| check(json!({"peer_network_range_check": {"ranges": ["10.1.0.0/16"], "action": a}}));
        assert!(nets("allow").pass(&linux) && !nets("deny").pass(&linux) && !nets("deny").pass(&Peer::default()));
        let geo = |a: &str, l: Value, country: &str, city: &str| {
            let place = Region { country: country.into(), city: city.into(), geoname: 0 };
            check(json!({"geo_location_check": {"locations": l, "action": a}})).pass(&Peer { place, ..Default::default() })
        };
        let whole = || json!([{"country_code": "DE"}, {"country_code": "JP"}]);
        assert!(geo("allow", whole(), "JP", "") && !geo("allow", whole(), "FR", "") && !geo("allow", whole(), "", ""));
        assert!(!geo("deny", whole(), "DE", "Berlin") && geo("deny", whole(), "FR", "") && !geo("deny", whole(), "", ""));
        let city = || json!([{"country_code": "DE", "city_name": "Berlin"}]);
        assert!(geo("allow", city(), "DE", "Berlin") && !geo("allow", city(), "DE", "Bonn") && !geo("allow", city(), "DE", ""));
        assert!(!geo("deny", city(), "DE", "Berlin") && geo("deny", city(), "DE", "Bonn") && geo("deny", city(), "FR", "Berlin"));
        assert!(!geo("deny", city(), "DE", ""), "不知道是哪个城市，不能放行");

        let mut p = policy(vec![json!({"sources": ["all"], "destinations": ["r"]})]);
        p["source_posture_checks"] = json!(["k"]);
        let mut st = state(
            5,
            json!({"policies": {"p": p}, "posture_checks": {"k": {"name": "", "checks": {"os_version_check": {"linux": {"min_kernel_version": "6.3"}}}}}}),
        );
        let plan = Plan::new(&st);
        assert_eq!(plan.accessible(&id(5)), ids(&[3, 4]));
        assert!(!plan.view(&id(5)).peers.has(&id(77)));
        st.posture_checks.clear();
        assert!(Plan::new(&st).accessible(&id(5)).is_empty());
    }

    /// 只有策略的来源设备要看，看的是自己系统里的路径；都在运行才放行，没有写自己系统的路径时不放行。
    #[test]
    fn running_programs() {
        let mut p = policy(vec![json!({"sources": ["a"], "destinations": ["r"]})]);
        p["source_posture_checks"] = json!(["k"]);
        let programs = json!([{"linux_path": "/usr/bin/av", "windows_path": "C:\\av.exe"}, {"linux_path": "/usr/bin/agent", "mac_path": "/agent"}]);
        let mut st = state(5, json!({"policies": {"p": p}, "posture_checks": {"k": {"name": "", "checks": {"process_check": {"processes": programs}}}}}));
        let plan = Plan::new(&st);
        assert_eq!(plan.view(&id(1)).look, ["/usr/bin/agent", "/usr/bin/av"]);
        assert!(plan.view(&id(5)).look.is_empty() && plan.accessible(&id(5)).is_empty());
        let mut run = |n: u8, os: &str, list: &[&str]| {
            let i = &mut st.peers.get_mut(&id(n)).unwrap().info;
            (i.os, i.running) = (os.into(), list.iter().map(|s| s.to_string()).collect());
            Plan::new(&st).accessible(&id(5))
        };
        assert!(run(1, "linux", &["/usr/bin/av"]).is_empty());
        assert!(run(2, "Windows 11", &["C:\\av.exe"]).is_empty());
        assert_eq!(run(1, "linux", &["/usr/bin/av", "/usr/bin/agent"]), ids(&[1]));
        assert_eq!(Plan::new(&st).view(&id(2)).look, ["C:\\av.exe"]);
    }

    #[test]
    fn labels() {
        let mut st = state(5, json!({"policies": {"p": policy(vec![json!({"sources": ["a"], "destinations": ["b"]})])}}));
        for (n, ok, l) in [(3, true, vec!["db", "web"]), (4, true, vec!["db"]), (5, true, vec!["db"]), (2, false, vec!["db"])] {
            let p = st.peers.get_mut(&id(n)).unwrap();
            (p.labels, p.info.labels) = (ok, l.into_iter().map(String::from).collect());
        }
        let of = |p: &Plan, n: u8| p.view(&id(n)).labels;
        let p = Plan::new(&st);
        assert_eq!(of(&p, 1), [("db".to_string(), ids(&[3, 4])), ("web".to_string(), ids(&[3]))], "看不见的和没有准许的不算");
        assert_eq!((of(&p, 5), of(&p, 2).len()), (vec![("db".to_string(), ids(&[5]))], 2));
        st.peers.get_mut(&id(4)).unwrap().held = true;
        assert_eq!(of(&Plan::new(&st), 1)[0].1, ids(&[3]));
    }

    #[test]
    fn addresses() {
        let kind = |s: &str| place(s).map(|p| p.0);
        assert_eq!((kind("1.1.1.1"), kind("1.1.1.0/24"), kind("fd00::1/128")), (Some(Kind::Host), Some(Kind::Subnet), Some(Kind::Host)));
        assert_eq!((kind("a.example"), kind("*.a.example")), (Some(Kind::Domain), Some(Kind::Domain)));
        for bad in ["", "localhost", "1.1.1", "a..b", "-a.b", "*.*.a", "a.*.b", "1.1.1.1/40", "a b.c"] {
            assert_eq!(kind(bad), None, "{bad}");
        }
        assert_eq!(numbers("Ubuntu 24.04"), Some(vec![24, 4]));
        assert!(numbers("6.10") > numbers("6.9") && numbers("6.8.0") == numbers("6.8") && numbers("无").is_none());
    }
}
