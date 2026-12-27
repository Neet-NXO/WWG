//! 用了控制台时，本机按它给出的视图行事：能与谁来往、能去哪些内网、用哪些出口、替别人转发什么。
//! 成员表里的 routes、exit 是没有控制台时用命令行批准的，此时不起作用。
use super::*;
use crate::guard::Scope;
use crate::names::{Book, Far};
use wwg_control::view::{self, View};

/// 设置里的这一项表示不用网络安排的出口；空着是照网络的安排。
pub const OFF: &str = "off";

/// 一次最多报这么多条流量记录，其余的留到下次。
const LOGGED: usize = 1000;

impl Node {
    /// 控制台给本机的视图；没有控制台时为空。
    pub(super) fn view(&self) -> Option<&View> {
        self.filter.as_ref().and_then(|_| Some(self.net.as_ref()?.client.view()))
    }
    /// 视图变了，重新整理。
    pub(super) fn review(&mut self) {
        let v = self.net.as_ref().map(|j| j.client.view());
        self.filter = v.filter(|v| **v != View::open()).map(Filter::new);
        let now = self.using.len();
        if now > 0 {
            let all = v.map(|v| v.reach.iter().map(|r| r.id.clone()).chain(v.exits.iter().map(|e| e.id.clone())).collect::<HashSet<_>>());
            self.using.retain(|k, _| all.as_ref().is_some_and(|a| a.contains(k)));
        }
    }
    /// 能不能与这个成员来往。
    pub(super) fn sees(&self, m: &Member) -> bool {
        self.view().is_none_or(|v| v.peers.has(&m.id))
    }
    /// 几个成员都能转发时排出先后：在线的在前，然后看优先级；都相同时正在用的不换，免得进行中的连接中断，再选近的。
    pub(super) fn ranked(&self, id: &str, via: &[(NodeId, u32)]) -> Vec<&Member> {
        let Some(j) = &self.net else { return vec![] };
        let (map, me, now) = (j.client.map(), self.id.id(), self.using.get(id));
        let rtt = |m: &Member| self.core.t.find(&m.id).and_then(|p| self.core.t.get(p)?.chan.as_ref()).map_or(f64::INFINITY, |c| c.link.srtt());
        let mut all: Vec<_> = via.iter().filter(|v| v.0 != me).filter_map(|v| Some((map.get(&v.0)?, v.1))).collect();
        let key = |x: &(&Member, u32)| (!self.up(x.0), x.1, Some(&x.0.id) != now);
        all.sort_by(|a, b| key(a).cmp(&key(b)).then_with(|| rtt(a.0).total_cmp(&rtt(b.0))));
        all.into_iter().map(|x| x.0).collect()
    }
    /// 记下现在用的是谁，返回刚换上的。只有一个可选的不必记。
    pub(super) fn settle(&mut self) -> Vec<NodeId> {
        let Some(v) = self.view() else { return vec![] };
        let all = v.reach.iter().map(|r| (&r.id, &r.via)).chain(v.exits.iter().map(|e| (&e.id, &e.via)));
        let new: HashMap<String, NodeId> = all.filter(|x| x.1.len() > 1).filter_map(|(id, via)| Some((id.clone(), self.ranked(id, via).first()?.id))).collect();
        let moved = new.iter().filter(|x| self.using.get(x.0) != Some(x.1)).map(|x| *x.1).collect();
        self.using = new;
        moved
    }
    /// 断了的隔一阵再试一次：流量已经改走别处，不会再有包去找它。
    pub(super) fn retry(&mut self, t: f64) {
        let Some(v) = self.view() else { return };
        let all = v.reach.iter().map(|r| &r.via).chain(v.exits.iter().map(|e| &e.via)).filter(|v| v.len() > 1).flatten();
        let lost = |p: &PeerId| self.core.t.get(*p).is_some_and(|x| x.lost && !x.away);
        let list: Vec<PeerId> = all.filter_map(|x| self.core.t.find(&x.0)).filter(lost).collect();
        list.into_iter().for_each(|p| self.core.dial(t, p));
    }
    /// 可以去的内网，以及用户有没有说不要。
    pub(super) fn reaches(&self) -> impl Iterator<Item = (&view::Reach, bool)> {
        let skip = |r: &view::Reach| self.prefs.skip.iter().any(|x| x == "*" || *x == r.id || *x == r.name);
        self.view().into_iter().flat_map(|v| &v.reach).map(move |r| (r, !skip(r)))
    }
    /// 是否要用全局出口：自己选的，或者网络安排的。
    pub(super) fn wants_exit(&self) -> bool {
        match &self.prefs.exit[..] {
            OFF => false,
            "" => self.view().is_some_and(|v| v.exits.iter().any(|e| e.global && e.auto)),
            _ => true,
        }
    }
    pub(super) fn managed_exit(&self, v: &View) -> Option<NodeId> {
        let all = || v.exits.iter().filter(|e| e.global);
        let pick = |e: &view::Exit| self.ranked(&e.id, &e.via).first().copied();
        // 几个出口都可以时：在线的，正在用的，写在前面的。
        let any = |list: &mut dyn Iterator<Item = &view::Exit>| list.filter_map(pick).min_by_key(|m| (!self.up(m), Some(m.id) != self.exit_now)).map(|m| m.id);
        match &self.prefs.exit[..] {
            OFF => None,
            "" => any(&mut all().filter(|e| e.auto)),
            "auto" => any(&mut all()),
            want => {
                if let Some(e) = all().find(|e| e.id == want || e.name == want) {
                    return pick(e).map(|m| m.id);
                }
                let m = self.net.as_ref()?.client.map().members().iter().find(|m| names(m, want))?;
                (all().any(|e| e.via.iter().any(|x| x.0 == m.id)) || self.borrowed().any(|b| b.1 == m.id)).then_some(m.id)
            }
        }
    }
    /// 这个成员能当哪一族的出口。它没有 IPv6 时会答复不可达，不必事先知道。
    pub(super) fn serves(&self, m: &Member) -> wwg_control::Exit {
        let Some(v) = self.view() else { return m.exit };
        let any = v.exits.iter().any(|e| e.via.iter().any(|x| x.0 == m.id));
        wwg_control::Exit { v4: any, v6: any && v.ipv6 }
    }
    /// 控制台下发的出口路由表。用户自己写过的网段以用户的为准。
    pub(super) fn managed_lanes(&self) -> impl Iterator<Item = Lane<'_>> {
        let own: HashSet<&Prefix> = self.prefs.exit_table.values().flatten().collect();
        self.view().into_iter().flat_map(|v| v.table.iter().map(move |t| (v, t))).map(move |(v, t)| {
            let nets = Cow::Owned(t.nets.iter().filter(|n| !own.contains(n)).copied().collect());
            let Some(id) = &t.via else { return Lane { via: DIRECT, nets, m: None, able: Default::default() } };
            let exit = v.exits.iter().find(|e| e.id == *id);
            let m = exit.and_then(|e| self.ranked(id, &e.via).first().copied());
            Lane { via: exit.map_or(id, |e| &e.name), nets, m, able: m.map(|m| self.serves(m)).unwrap_or_default() }
        })
    }
    /// 要记录哪些流量；管理员没有要求时为空。
    pub(super) fn logged(&self) -> Option<Scope> {
        let v = self.view()?;
        let sizes = v.log?.sizes;
        let nets = v.reach.iter().flat_map(|r| match &r.to {
            Target::Net(p) if !p.is_default() => vec![*p],
            Target::Domains(_) => self.far.at(&r.id).map(Prefix::host).collect(),
            _ => vec![],
        });
        Some(Scope { sizes, nets: nets.filter(|p| wwg_base::is_public(p.addr)).collect() })
    }
    /// 看看合规检查要的程序是不是在运行、要的证书在不在，变了就报告。没有这些检查时什么也不做。
    pub(super) fn look_around(&mut self) {
        self.show_certs();
        let look = self.view().map_or(&[][..], |v| &v.look);
        if look.is_empty() && self.running.is_empty() {
            return;
        }
        let now = crate::info::running(look);
        if now != self.running {
            self.running = now;
            self.report();
        }
    }
    fn show_certs(&mut self) {
        let Some(j) = self.net.as_mut().filter(|_| self.filter.is_some()) else { return };
        match &j.client.view().prove {
            Some(want) if self.certs.look(&self.id.id(), want, &self.prefs.certs) => self.certs.told = j.client.prove(&self.certs.proofs),
            Some(_) => {}
            None => self.certs = Certs::default(),
        }
    }
    /// 控制台要求出示证书，却没有找到合适的：到哪里找过。
    pub(super) fn uncertified(&self) -> Option<&Path> {
        let want = self.view()?.prove.is_some();
        (want && self.certs.proofs.all.is_empty()).then_some(&self.prefs.certs)
    }
    /// 控制台要求运行而没有在运行的程序，和没有准许的域名标签。
    pub(super) fn missing(&self) -> (Vec<&String>, Vec<&String>) {
        let (Some(v), me) = (self.view(), self.id.id()) else { return (vec![], self.prefs.labels.iter().collect()) };
        let mine = |l: &str| v.labels.iter().any(|x| x.0 == l && x.1.contains(&me));
        (v.look.iter().filter(|p| !self.running.contains(p)).collect(), self.prefs.labels.iter().filter(|l| !mine(l)).collect())
    }
    /// 把攒下的流量记录报给控制台。没有连着控制器时先留着。
    pub(super) fn tell_flows(&mut self, t: f64) {
        let Some(j) = self.net.as_mut().filter(|j| self.scope.is_some() && j.control.up && j.client.joined()) else { return };
        let (clock, mut out, mut lost) = (unix_ms() as f64 / 1e3, vec![], 0);
        for x in self.core.t.peers.iter_mut().flatten() {
            if let Some(m) = &mut x.guard.meter {
                lost += m.collect(t, clock, x.id, LOGGED - out.len(), &mut out);
            }
        }
        if out.is_empty() {
            return;
        }
        let (asked, served) = (self.far.names(), &self.core.access.names);
        for f in &mut out {
            let name = if f.ours { asked.get(&f.to.0).copied() } else { served.get(&f.to.0).and_then(|n| n.last()).map(|n| &*n.0) };
            f.name = name.filter(|n| n.len() <= wwg_control::flow::NAME).unwrap_or_default().into();
        }
        j.client.flows(&out, lost);
        self.client_wake = t;
    }
    /// 控制台安排本机转发的。
    pub(super) fn duties(&self, v: &View) -> Vec<Forward> {
        let mut out: Vec<Forward> = vec![];
        let mut add = |to: Prefix, masquerade: bool| match out.iter_mut().find(|f| f.to == to) {
            // 同一网段在几处出现，有一处要伪装就伪装：不伪装而内网没有回程路由的话，谁都不通。
            Some(f) => f.masquerade |= masquerade,
            None => out.push(Forward { to, masquerade }),
        };
        let wide = ["0.0.0.0/0", "::/0", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"];
        for f in v.forward.iter().filter(|_| self.prefs.serve) {
            match &f.to {
                Target::Net(p) if !p.is_default() => add(*p, f.masquerade),
                Target::Internet => {
                    [IpAddr::from(Ipv4Addr::UNSPECIFIED), Ipv6Addr::UNSPECIFIED.into()].into_iter().for_each(|a| add(Prefix::new(a, 0), f.masquerade))
                }
                // 地址要解析了才知道，所以都可以转发，去哪里由收包时的核对决定。
                Target::Domains(_) => {
                    let all = wide.iter().map(|p| p.parse().expect("常量")).chain(self.core.access.local.iter().copied());
                    all.for_each(|p| add(p, f.masquerade));
                }
                _ => {}
            }
        }
        out
    }
    /// 替别人转发到某些域名。
    pub(super) fn names_served(&self) -> impl Iterator<Item = &String> {
        let all = self.view().into_iter().flat_map(|v| &v.forward).filter(|_| self.prefs.serve);
        all.filter_map(|f| if let Target::Domains(d) = &f.to { Some(d) } else { None }).flatten()
    }

    /// 怎样替本机解析域名。rest 是其余的域名问谁，空为控制台指定的，没有指定就是系统原来的。
    pub(super) fn book(&self, v: &View, me: &Member, rest: Vec<SocketAddr>) -> Option<Book> {
        if !v.dns.managed || !self.prefs.dns {
            return None;
        }
        let j = self.net.as_ref()?;
        let (map, small) = (j.client.map(), |s: &str| s.trim_matches('.').to_ascii_lowercase());
        let (four, six) = (me.ip4.is_some() && self.core.access.own.iter().any(|a| a.is_ipv4()), v.ipv6);
        let mut pools: Vec<Prefix> = j.client.net().pool.filter(|_| four).into_iter().collect();
        pools.extend(six.then(|| wwg_control::net6(&map.net())));
        // 系统把查询发到地址段的最后一个地址，它不会分给成员。
        let last = |p: &Prefix| match p.addr {
            IpAddr::V4(a) => IpAddr::from(Ipv4Addr::from(a.to_bits() | u32::MAX.checked_shr(p.len as u32).unwrap_or(0))),
            IpAddr::V6(a) => IpAddr::from(Ipv6Addr::from(a.to_bits() | 53)),
        };
        let addrs = |m: &Member| m.addrs().filter(|a| if a.is_ipv4() { four } else { six }).collect::<Vec<_>>();
        let hosts = map.members().iter().filter(|m| m.id == me.id || self.sees(m)).map(|m| (small(&m.name), addrs(m))).collect();
        // 在线的优先；都不在时照样给出地址，好让程序说“连不上”而不是“没有这个域名”。
        let shared = |ids: &[NodeId]| {
            let all: Vec<&Member> = ids.iter().filter_map(|id| map.get(id)).filter(|m| m.id == me.id || self.sees(m)).collect();
            let up = |m: &&&Member| m.online || m.id == me.id;
            let some = all.iter().any(|m| up(&m));
            all.iter().filter(|m| !some || up(m)).flat_map(|m| addrs(m)).collect::<Vec<_>>()
        };
        let labels = v.labels.iter().map(|(l, ids)| (l.clone(), shared(ids))).filter(|l| !l.1.is_empty()).collect();
        let far = self.reaches().filter(|r| r.1 && !r.0.via.iter().any(|x| x.0 == me.id)).filter_map(|(r, _)| {
            let Target::Domains(d) = &r.to else { return None };
            Some(Far { id: r.id.clone(), domains: d.iter().map(|d| small(d)).collect(), servers: self.asked_for(&r.id, &r.via, four) })
        });
        let at = |s: &view::Servers| s.at.iter().map(|a| SocketAddr::from(*a)).collect::<Vec<_>>();
        let servers = v.dns.servers.iter().flat_map(|s| s.domains.iter().map(move |d| (small(d), at(s)))).collect();
        let rest = if rest.is_empty() { v.dns.servers.iter().filter(|s| s.domains.is_empty()).flat_map(at).collect() } else { rest };
        let zone = |z: &view::Zone| view::Zone { domain: small(&z.domain), ..z.clone() };
        let zones = v.dns.zones.iter().map(zone).collect();
        Some(Book { at: pools.first().map(last), domain: small(&v.dns.domain), hosts, labels, pools, zones, far: far.collect(), servers, rest })
    }
    /// 经别的成员才能到达的域名，由谁解析：现在用的那个。
    fn asked_for(&self, id: &str, via: &[(NodeId, u32)], four: bool) -> Vec<SocketAddr> {
        let first = self.ranked(id, via).first().copied();
        let at = |m: &Member| m.ip4.filter(|_| four).map_or(m.ip6.into(), IpAddr::from);
        first.map(|m| (at(m), 53).into()).into_iter().collect()
    }
    /// 搜索域。
    pub(super) fn search(&self, v: &View) -> Vec<String> {
        let more = v.dns.servers.iter().filter(|s| s.search).flat_map(|s| &s.domains).chain(v.dns.zones.iter().filter(|z| z.search).map(|z| &z.domain));
        let mut all: Vec<String> = [&v.dns.domain].into_iter().chain(more).filter(|d| !d.is_empty()).cloned().collect();
        let mut seen = HashSet::new();
        all.retain(|d| seen.insert(d.clone()));
        all
    }
    /// 不能让域名的解析结果改道的地址：成员的，和本机直连的网段。
    fn taken(&self) -> Vec<Prefix> {
        let net = self.net.as_ref().map(|j| [j.client.net().pool, Some(wwg_control::net6(&j.client.map().net()))]);
        net.into_iter().flatten().flatten().collect()
    }
    /// 经别的成员才能到达的域名有了结果。有新地址时先设好路由。
    pub(super) fn learn(&mut self, t: f64, id: &str, name: &str, data: &[u8], mine: bool) {
        let six = self.view().is_some_and(|v| v.ipv6);
        let taken: Vec<Prefix> = self.taken().into_iter().chain(self.core.access.local.iter().copied()).collect();
        let got = crate::far::addresses(data, six, &taken);
        if self.far.note(t, id, name, crate::names::kind(data), &got, mine) {
            trace!("{name} 解析为 {got:?}，经 {id}");
            self.apply(t);
        }
    }
    /// 替成员 id 解析 name 有了结果，记下这些地址，它随后就会来连。
    pub(super) fn served(&mut self, t: f64, name: &str, data: &[u8]) {
        if self.names_served().any(|d| crate::names::matches(name, &d.to_ascii_lowercase())) {
            let got = crate::far::addresses(data, true, &self.taken());
            crate::far::serve(&mut self.core.access.names, t, name, &got);
        }
    }
    /// 换了负责转发的，或者它重新连上了：再问一遍，让它记得这些域名的地址。
    pub(super) fn renew(&self, t: f64, all: bool, from: impl Fn(&NodeId) -> bool) {
        let (Some(v), Some(me)) = (self.view(), self.net.as_ref().and_then(|j| j.client.me())) else { return };
        let four = me.ip4.is_some();
        let first = |id: &str| v.reach.iter().find(|r| r.id == id).and_then(|r| Some((r, self.ranked(&r.id, &r.via).first()?.id)));
        for (id, name, kind) in self.far.stale(t, all, |id| first(id).is_some_and(|x| from(&x.1))) {
            if let Some((r, _)) = first(&id) {
                self.dns.renew(me.id, &id, &name, kind, &self.asked_for(&id, &r.via, four));
            }
        }
    }
    /// 界面上看到的内网：能不能去，现在经谁。
    pub(super) fn reach_status(&self) -> Vec<Value> {
        let one = |(r, on): (&view::Reach, bool)| {
            let via = self.ranked(&r.id, &r.via);
            let to = match &r.to {
                Target::Net(p) => vec![p.to_string()],
                Target::Domains(d) => d.clone(),
                _ => vec![],
            };
            let first = via.first().filter(|m| m.online);
            json!({ "id": r.id, "name": r.name, "to": to, "used": on, "via": first.map(|m| &m.name), "routers": via.iter().map(|m| &m.name).collect::<Vec<_>>() })
        };
        self.reaches().map(one).collect()
    }
    pub(super) fn exit_status(&self) -> Vec<Value> {
        let all = self.view().into_iter().flat_map(|v| &v.exits).filter(|e| e.global);
        all.map(|e| {
            let via = self.ranked(&e.id, &e.via);
            json!({ "id": e.id, "name": e.name, "auto": e.auto, "online": via.first().is_some_and(|m| m.online), "routers": via.iter().map(|m| &m.name).collect::<Vec<_>>() })
        })
        .collect()
    }
}
