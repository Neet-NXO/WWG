//! 设备、安装密钥、用户组，以及设备事件的处理。

use super::*;
use crate::util::new_id;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::Ordering::Relaxed;
use wwg_control::PendingInfo;

/// 临时设备离线这么久就删除。
const EPHEMERAL: i64 = 600;
/// 用户自己加设备的码，有效一小时。
const ENROLL: i64 = 3600;
const DAY: i64 = 86400;

impl Api {
    /// 处理一批设备事件，再看有没有到期的事。返回下一件到期的事的时刻。
    pub(super) fn absorb(&self, mut batch: Vec<Event>) -> Result<Option<Time>> {
        let mut at = lock(&self.from);
        for e in &mut batch {
            match e {
                Event::Online { id, from: Some(a) } => {
                    *a = a.to_canonical();
                    at.insert(*id, *a);
                }
                Event::Online { id, from: None } | Event::Left { id } => drop(at.remove(id)),
                _ => {}
            }
        }
        drop(at);
        for e in batch.extract_if(.., |e| matches!(e, Event::Proofs { .. })) {
            if let Event::Proofs { id, proofs } = e {
                lock(&self.proofs).insert(id, proofs);
            }
        }
        let Some(st) = self.store.get() else { return Ok(None) };
        let flows: Vec<Event> = batch.extract_if(.., |e| matches!(e, Event::Flows { .. })).collect();
        batch.extract_if(.., |e| matches!(e, Event::Piece { .. } | Event::Packed { .. })).for_each(|e| self.jobs.take(e));
        let r = self.take(&st, batch);
        self.flows(flows);
        // 没处理成的事件不会再来，所以下次从头对账。
        self.synced.store(r.is_ok(), Relaxed);
        r
    }
    fn take(&self, st: &Arc<State>, mut batch: Vec<Event>) -> Result<Option<Time>> {
        let now = Time::now();
        if !self.synced.load(Relaxed) {
            // 控制台没开着的时候，成员可能有变化。
            let members = self.members()?;
            let known: HashMap<NodeId, &MemberInfo> = members.iter().map(|m| (m.member.id, m)).collect();
            batch.extend(st.peers.keys().filter(|p| !known.contains_key(*p)).map(|p| Event::Left { id: *p }));
            batch.extend(members.iter().filter(|m| !st.peers.contains_key(&m.member.id)).map(|m| Event::Joined { id: m.member.id, code: m.code }));
            let mut away = lock(&self.away);
            // 控制器刚重启时谁都还没连上，记着的在线时刻也可能是很久以前存的，所以离线从现在算起。
            for m in members.iter().filter(|m| !m.member.online) {
                away.entry(m.member.id).or_insert(now);
            }
        }
        for e in &batch {
            match e {
                Event::Online { id, .. } => drop(lock(&self.away).remove(id)),
                Event::Offline { id } => drop(lock(&self.away).insert(*id, now)),
                Event::Left { id } => {
                    lock(&self.away).remove(id);
                    lock(&self.proofs).remove(id);
                    self.live.forget(id);
                    self.jobs.forget(id);
                }
                _ => {}
            }
        }
        let certs = self.certs(st, now);
        let news = !certs.is_empty()
            || batch.iter().any(|e| match e {
                Event::Joined { .. } | Event::Waiting { .. } | Event::Left { .. } | Event::Info { .. } => true,
                Event::Online { id, from } => st.peers.get(id).is_some_and(|p| p.from != *from),
                _ => false,
            });
        if news {
            self.change(&Who::default(), |s, log| {
                for (id, c) in certs {
                    s.peers.entry(id).and_modify(|p| p.certs = c);
                }
                for e in batch {
                    match e {
                        Event::Joined { id, code } => {
                            joined(s, log, id, code, now);
                            let from = lock(&self.from).get(&id).copied();
                            if from.is_some() {
                                self.locate(s, &id, from);
                            }
                        }
                        Event::Waiting { id, name } => log.add("wwg.peer.pending", id, &[("name", &name)]),
                        Event::Online { id, from } => self.locate(s, &id, from),
                        Event::Left { id } if s.peers.contains_key(&id) => {
                            forget(s, &id);
                            log.add("wwg.peer.leave", id, &[]);
                        }
                        Event::Info { id, info } => {
                            if let Some(p) = s.peers.get_mut(&id) {
                                p.info = info;
                            }
                        }
                        _ => {}
                    }
                }
                Ok(())
            })?;
        }
        lock(&self.proofs).clear(); // 写进盘里了才算；没写成的，下次再来
        self.expire(now)
    }
    /// 核对设备出示的证书，返回资格有变化的。
    fn certs(&self, st: &Arc<State>, now: Time) -> Vec<(NodeId, BTreeMap<String, Time>)> {
        let all = lock(&self.proofs);
        if all.is_empty() {
            return vec![];
        }
        let plan = self.plan(st);
        let good = all.iter().filter_map(|(id, p)| Some((*id, self.certs.verify(id, p, plan.asked(id), now)?)));
        good.filter(|(id, c)| st.peers.get(id).is_some_and(|p| p.certs != *c)).collect()
    }
    fn locate(&self, s: &mut State, id: &NodeId, from: Option<IpAddr>) {
        if let Some(p) = s.peers.get_mut(id).filter(|p| p.from != from) {
            (p.from, p.place) = (from, self.geo.find(from));
        }
    }
    /// 设备上报的流量记录。
    fn flows(&self, all: Vec<Event>) {
        let (Some(st), false) = (self.store.get(), all.is_empty()) else { return };
        let Ok(members) = self.members() else { return };
        let (names, streaming) = (Names::new(&st, &members), self.streaming());
        for e in all {
            let Event::Flows { id, flows, lost } = e else { continue };
            // 刚关掉的时候，设备还会报来一些。
            if !names.wants(&id) {
                continue;
            }
            if lost > 0 {
                eprintln!("设备 {} 的连接太多，有 {lost} 条没有记进流量记录", self.title(&st, &id));
            }
            match lock(&self.traffic).append(id, flows, &names, streaming) {
                Ok(rows) if rows.is_empty() => {}
                Ok(rows) => self.stream_flows(rows),
                Err(e) => eprintln!("流量记录写不进去：{e}"),
            }
        }
    }
    /// 让事件线程醒来重算到期的事。
    pub(super) fn nudge(&self) {
        self.event(Event::Tick);
    }

    /// 到期的登录、闲置的设备、离线太久的临时设备、用过或过期的个人加入码。
    pub(super) fn expire(&self, now: Time) -> Result<Option<Time>> {
        let Some(st) = self.store.get() else { return Ok(None) };
        let away = lock(&self.away).clone();
        let mut next: Option<Time> = None;
        let mut due = |t: Time| {
            if t > now {
                next = Some(next.map_or(t, |n| n.min(t)));
            }
            t <= now
        };
        let (mut stale, mut dead) = (vec![], vec![]);
        for (id, p) in &st.peers {
            if p.ephemeral && away.get(id).is_some_and(|t| due(t.plus_secs(EPHEMERAL))) {
                dead.push(*id);
            }
            if p.expired || p.user.is_empty() {
                continue; // 用安装密钥加入的设备不过期
            }
            let login =
                st.settings.peer_login_expiration_enabled && p.login_expiration && due(p.last_login.plus_secs(st.settings.peer_login_expiration.into()));
            let idle = st.settings.peer_inactivity_expiration_enabled
                && p.inactivity_expiration
                && away.get(id).is_some_and(|t| due(t.plus_secs(st.settings.peer_inactivity_expiration.into())));
            if login || idle {
                stale.push(*id);
            }
        }
        let over: Vec<(String, u32)> =
            st.setup_keys.iter().filter(|k| !k.1.user.is_empty() && (k.1.state(now) != "valid" || due(k.1.expires))).map(|k| (k.0.clone(), k.1.code)).collect();
        // 过期的安装密钥也要从控制器里拿掉，好让出位置；库里的记录留着。
        let spent: Vec<u32> =
            st.setup_keys.values().filter(|k| k.live && k.user.is_empty() && (due(k.expires) || k.state(now) != "valid")).map(|k| k.code).collect();
        self.jobs.expire(now).map(&mut due);
        let lapsed: Vec<NodeId> = st.peers.iter().filter(|p| p.1.certs.values().filter(|t| due(**t)).count() > 0).map(|p| *p.0).collect();
        if certified(&st) {
            due(Certs::next(now));
            let w = Certs::window(now);
            if self.window.swap(w, Relaxed) != w {
                self.backend.refresh(); // 换了随机数，请设备重新证明
            }
        }
        if !dead.is_empty() {
            self.command(Command::Kick { nodes: dead.iter().map(NodeId::to_string).collect() })?;
        }
        for c in over.iter().map(|k| k.1).chain(spent.iter().copied()) {
            // 控制器里可能已经没有了，不算出错。
            let _ = self.backend.command(Command::DropCode { id: c });
        }
        if !(stale.is_empty() && dead.is_empty() && over.is_empty() && spent.is_empty() && lapsed.is_empty()) {
            let names = if stale.is_empty() { HashMap::new() } else { self.names(&st)? };
            self.change(&Who::default(), |s, log| {
                for id in &stale {
                    if let Some(p) = s.peers.get_mut(id) {
                        p.expired = true;
                        log.add("peer.login.expire", id, &[("name", names.get(id).map_or("", |n| n))]);
                    }
                }
                for id in &lapsed {
                    s.peers.entry(*id).and_modify(|p| p.certs.retain(|_, t| *t > now));
                }
                for id in &dead {
                    forget(s, id);
                    log.add("wwg.peer.leave", id, &[("reason", "临时设备离线超过 10 分钟")]);
                }
                over.iter().for_each(|k| drop(s.setup_keys.remove(&k.0)));
                s.setup_keys.values_mut().filter(|k| spent.contains(&k.code)).for_each(|k| k.live = false);
                Ok(())
            })?;
        }
        Ok(next)
    }
}

fn joined(s: &mut State, log: &mut Log, id: NodeId, code: u32, now: Time) {
    if s.peers.contains_key(&id) {
        return;
    }
    let hold = s.settings.extra.peer_approval_enabled;
    let mut p = Peer { created_at: now, last_login: now, login_expiration: true, ..Default::default() };
    let mut groups = vec![];
    if let Some((kid, k)) = s.setup_keys.iter_mut().find(|k| k.1.code == code && code != 0) {
        k.used += 1;
        k.last_used = now;
        p.setup_key = kid.clone();
        (p.ephemeral, p.labels) = (k.ephemeral, k.labels);
        p.user = k.user.clone();
        // 建这张密钥时还不需要审批，后来才打开的：先扣下来等批准。
        p.held = hold && k.approve;
        groups.clone_from(&k.auto_groups);
        log.add(if k.user.is_empty() { "peer.setupkey.add" } else { "peer.user.add" }, id, &[("setup_key", &k.name), ("setup_key_id", kid)]);
        if k.usage_limit != 0 && k.used == k.usage_limit && k.reusable {
            log.add("setupkey.overuse", kid, &[("name", &k.name)]);
        }
    } else {
        log.add("peer.setupkey.add", id, &[]);
    }
    if p.held {
        log.add("wwg.peer.pending", id, &[]);
    }
    if let Some(u) = s.users.get(&p.user) {
        groups.extend(u.auto_groups.iter().cloned());
    }
    for g in groups {
        if let Some(g) = s.groups.get_mut(&g).filter(|g| g.name != ALL) {
            g.peers.insert(id);
        }
    }
    s.peers.insert(id, p);
}
/// 设备已经不在网络里：各处提到它的地方一并去掉。
fn forget(s: &mut State, id: &NodeId) {
    s.peers.remove(id);
    s.groups.values_mut().for_each(|g| g.peers.retain(|p| p != id));
    s.exit_nodes.values_mut().for_each(|x| x.peers.retain(|p| p.peer_id != *id));
    s.networks.values_mut().for_each(|n| n.routers.retain(|_, r| r.peer != Some(*id)));
    s.routes.retain(|_, r| r.peer != Some(*id));
    let text = id.to_string();
    let gone = |r: &Option<Resource>| r.as_ref().is_some_and(|r| r.kind == Kind::Peer && r.id == text);
    for p in s.policies.values_mut() {
        p.rules.retain(|r| !gone(&r.source) && !gone(&r.destination));
    }
    s.policies.retain(|_, p| !p.rules.is_empty());
}

#[derive(Deserialize)]
struct EditPeer {
    name: String,
    ssh_enabled: bool,
    login_expiration_enabled: bool,
    inactivity_expiration_enabled: bool,
    #[serde(default)]
    approval_required: Option<bool>,
    #[serde(default)]
    ip: Option<std::net::Ipv4Addr>,
    #[serde(default)]
    ipv6: Option<std::net::Ipv6Addr>,
}
#[derive(Deserialize)]
struct NewKey {
    name: String,
    #[serde(rename = "type")]
    kind: String,
    expires_in: i64,
    #[serde(default)]
    auto_groups: Vec<String>,
    #[serde(default)]
    usage_limit: u32,
    #[serde(default)]
    ephemeral: bool,
    #[serde(default)]
    allow_extra_dns_labels: bool,
}
#[derive(Deserialize)]
struct EditGroup {
    name: String,
    #[serde(default)]
    peers: BTreeSet<NodeId>,
    #[serde(default)]
    resources: Vec<Resource>,
}

impl Ctx<'_> {
    pub(super) fn peers(&self, method: &str, path: &[&str]) -> Result<Option<Response>> {
        match (method, path) {
            ("GET", ["peers"]) => self.list_peers(),
            (_, ["peers", "edr", ..]) => Ok(None),
            ("GET", ["peers", id]) => {
                let id = peer_id(id)?;
                self.may_see(&id)?;
                ok(&self.one_peer(&id)?)
            }
            ("PUT", ["peers", id]) => self.edit_peer(&peer_id(id)?),
            ("DELETE", ["peers", id]) => self.drop_peer(&peer_id(id)?),
            ("GET", ["peers", id, "accessible-peers"]) => {
                let id = peer_id(id)?;
                self.may_see(&id)?;
                let near: BTreeSet<NodeId> = self.api.plan(&self.st).accessible(&id).into_iter().collect();
                let members = self.api.members()?;
                let v = members.iter().filter(|m| near.contains(&m.member.id));
                let keep = ["id", "name", "ip", "ipv6", "dns_label", "user_id", "os", "country_code", "city_name", "geoname_id", "connected", "last_seen"];
                let v = v.map(|m| {
                    let Value::Object(mut o) = self.peer_json(&self.st, m) else { unreachable!() };
                    o.retain(|k, _| keep.contains(&k.as_str()));
                    o
                });
                ok(&v.collect::<Vec<_>>())
            }
            // 用户自己加设备：一次性的加入码，用它加入的设备归自己。
            ("POST", ["wwg", "enroll"]) => {
                let expires = Time::now().plus_secs(ENROLL);
                let hold = self.st.settings.extra.peer_approval_enabled && !self.role.may("peers", Op::Update);
                let (id, code) = (new_id(), self.new_code(ENROLL, true, 1, !hold)?);
                let k = SetupKey { user: self.uid.clone(), approve: !hold, ..key("", &code, expires, 1, false) };
                self.keep_key(&id, k, &code)?;
                ok(&json!({"key": code.code, "expires": expires}))
            }
            // 登录过期的设备，由主人或管理员在网页上续期。
            ("POST", ["wwg", "peers", id, "login"]) => {
                let id = peer_id(id)?;
                if !self.owns(&id) {
                    self.need("peers", Op::Update)?;
                }
                self.change(|s, log| {
                    let p = s.peers.get_mut(&id).ok_or_else(|| Fail::missing("这台设备"))?;
                    (p.expired, p.last_login) = (false, Time::now());
                    log.add("user.peer.login", id, &[]);
                    Ok(())
                })?;
                if let Some(t) = lock(&self.api.away).get_mut(&id) {
                    *t = Time::now(); // 闲置也从现在重新算
                }
                self.api.nudge();
                ok(&self.one_peer(&id)?)
            }

            ("GET", ["setup-keys"]) => {
                self.need("setup_keys", Op::Read)?;
                ok(&self.st.setup_keys.iter().filter(|k| k.1.user.is_empty()).map(|(id, k)| key_json(id, k)).collect::<Vec<_>>())
            }
            ("GET", ["setup-keys", id]) => {
                self.need("setup_keys", Op::Read)?;
                ok(&key_json(id, self.key(id)?))
            }
            ("POST", ["setup-keys"]) => self.add_key(),
            ("PUT", ["setup-keys", id]) => self.edit_key(id),
            ("DELETE", ["setup-keys", id]) => {
                self.need("setup_keys", Op::Delete)?;
                self.revoke(self.key(id)?)?;
                self.change(|s, log| {
                    let k = s.setup_keys.remove(*id).ok_or_else(|| Fail::missing("这张安装密钥"))?;
                    log.add("setupkey.delete", id, &[("name", &k.name)]);
                    Ok(())
                })?;
                gone()
            }

            ("GET", ["groups"]) => {
                self.need("groups", Op::Read)?;
                let names = self.names()?;
                let list = self.st.groups.iter().filter(|g| self.req.arg("name").is_none_or(|n| n == g.1.name));
                let v: Vec<Value> = list.map(|g| group_json(&self.st, g.0, &names)).collect();
                if v.is_empty() && self.req.arg("name").is_some() {
                    return Err(Fail::missing("这个组"));
                }
                ok(&v)
            }
            ("GET", ["groups", id]) => {
                self.need("groups", Op::Read)?;
                if !self.st.groups.contains_key(*id) {
                    return Err(Fail::missing("这个组"));
                }
                ok(&group_json(&self.st, id, &self.names()?))
            }
            ("POST", ["groups"]) => {
                self.need("groups", Op::Create)?;
                let (id, e): (_, EditGroup) = (new_id(), self.body()?);
                self.put_group(&id, e, true)
            }
            ("PUT", ["groups", id]) => {
                self.need("groups", Op::Update)?;
                let g = self.st.groups.get(*id).ok_or_else(|| Fail::missing("这个组"))?;
                self.put_group(id, self.merge(g, &[])?, false)
            }
            ("DELETE", ["groups", id]) => {
                self.need("groups", Op::Delete)?;
                self.change(|s, log| {
                    let g = s.groups.get(*id).ok_or_else(|| Fail::missing("这个组"))?;
                    if g.name == ALL {
                        return Err(Fail::invalid("All 组包含全部设备，不能删除。"));
                    }
                    if let Some(user) = used(s, id) {
                        return Err(Fail::bad(format!("组“{}”还在被{user}使用，请先从那里移除。", g.name)));
                    }
                    log.add("group.delete", id, &[("name", &g.name)]);
                    s.groups.remove(*id);
                    Ok(())
                })?;
                gone()
            }
            _ => Ok(None),
        }
    }

    fn may_see(&self, id: &NodeId) -> Result<()> {
        if self.role.may("peers", Op::Read) || self.mine().contains(id) {
            return Ok(());
        }
        Err(Fail::denied("你不能查看这台设备。"))
    }
    /// 普通用户看得到的：自己的设备，以及它们能连接的。
    fn mine(&self) -> BTreeSet<NodeId> {
        if self.st.settings.regular_users_view_blocked {
            return self.st.peers.iter().filter(|p| p.1.user == self.uid).map(|p| *p.0).collect();
        }
        let plan = self.api.plan(&self.st);
        let own = self.st.peers.iter().filter(|p| p.1.user == self.uid).map(|p| *p.0);
        own.flat_map(|p| plan.accessible(&p).into_iter().chain([p])).collect()
    }
    fn pending(&self) -> Result<Vec<PendingInfo>> {
        match self.api.command(Command::Pending)? {
            Reply::Pending { devices, .. } => Ok(devices),
            r => Err(odd(r)),
        }
    }

    fn list_peers(&self) -> Result<Option<Response>> {
        let all = self.role.may("peers", Op::Read);
        let (members, plan) = (self.api.members()?, self.api.plan(&self.st));
        let mine = if all { BTreeSet::new() } else { self.mine() };
        let shown = members.iter().filter(|m| all || mine.contains(&m.member.id));
        let mut v: Vec<Value> = shown
            .map(|m| {
                let mut p = self.peer_json(&self.st, m);
                p["accessible_peers_count"] = plan.accessible_count(&m.member.id).into();
                p
            })
            .collect();
        if all {
            v.extend(self.pending()?.iter().map(|p| {
                let mut p = self.pending_json(p);
                p["accessible_peers_count"] = 0.into();
                p
            }));
        }
        for (k, field) in [("name", "name"), ("ip", "ip")] {
            if let Some(want) = self.req.arg(k) {
                v.retain(|p| p[field] == want);
            }
        }
        ok(&v)
    }
    fn one_peer(&self, id: &NodeId) -> Result<Value> {
        let st = self.fresh();
        if let Some(m) = self.api.members()?.iter().find(|m| m.member.id == *id) {
            return Ok(self.peer_json(&st, m));
        }
        let p = self.pending()?.into_iter().find(|p| p.id == *id).ok_or_else(|| Fail::missing("这台设备"))?;
        Ok(self.pending_json(&p))
    }
    fn peer_json(&self, st: &State, m: &MemberInfo) -> Value {
        let (blank, id) = (Peer::default(), &m.member.id);
        let p = st.peers.get(id).unwrap_or(&blank);
        let title = if p.title.is_empty() { &m.member.name } else { &p.title };
        let groups: Vec<Value> = st.groups_of(id).filter_map(|g| group_min(st, g.0)).collect();
        let six = st.groups_of(id).any(|g| st.settings.ipv6_enabled_groups.contains(g.0));
        let from = p.from.map(|a| a.to_string()).unwrap_or_default();
        let nics: Vec<Value> = p.info.nics.iter().map(|n| json!({"net_ip": n.0, "mac": n.1})).collect();
        let or = |a: &str, b: &str| if a.is_empty() { b.to_string() } else { a.to_string() };
        let mut v = json!({
            "id": id, "name": title, "created_at": p.created_at, "ip": m.member.ip4.map(|a| a.to_string()).unwrap_or_default(),
            "network_addresses": nics, "connection_ip": from, "connected": m.member.online, "last_seen": Time(m.seen as i64 * 1000),
            "os": or(&p.info.os, &m.platform), "kernel_version": p.info.kernel, "geoname_id": p.place.geoname, "version": p.info.version, "groups": groups,
            "ssh_enabled": false, "user_id": p.user, "hostname": or(&p.info.hostname, &m.member.name), "ui_version": "",
            "dns_label": format!("{}.{}", m.member.name, st.settings.dns_domain),
            "login_expiration_enabled": p.login_expiration && !p.user.is_empty(), "login_expired": p.expired, "last_login": p.last_login,
            "inactivity_expiration_enabled": p.inactivity_expiration, "approval_required": p.held, "country_code": p.place.country, "city_name": p.place.city,
            "serial_number": p.info.serial, "extra_dns_labels": p.labels(), "ephemeral": p.ephemeral, "local_flags": {"remote_jobs_allowed": p.info.jobs},
        });
        if six {
            v["ipv6"] = json!(m.member.ip6);
        }
        v
    }
    /// 等待批准的设备还不是成员，没有地址。
    fn pending_json(&self, p: &PendingInfo) -> Value {
        let since = Time(p.since as i64 * 1000);
        json!({
            "id": p.id, "name": p.name, "created_at": since, "ip": "", "network_addresses": [], "connection_ip": "", "connected": false,
            "last_seen": since, "os": p.platform, "kernel_version": "", "geoname_id": 0, "version": "", "groups": [], "ssh_enabled": false,
            "user_id": "", "hostname": p.name, "ui_version": "", "dns_label": "", "login_expiration_enabled": false, "login_expired": false,
            "last_login": since, "inactivity_expiration_enabled": false, "approval_required": true, "country_code": "", "city_name": "",
            "serial_number": "", "extra_dns_labels": [], "ephemeral": false,
        })
    }

    fn edit_peer(&self, id: &NodeId) -> Result<Option<Response>> {
        self.need("peers", Op::Update)?;
        let members = self.api.members()?;
        let Some(m) = members.iter().find(|m| m.member.id == *id) else {
            // 还没有批准的，只能批准。
            let p = self.pending()?.into_iter().find(|p| p.id == *id).ok_or_else(|| Fail::missing("这台设备"))?;
            #[derive(Deserialize)]
            struct Admit {
                #[serde(default)]
                name: String,
                approval_required: Option<bool>,
            }
            let a: Admit = self.body()?;
            if a.approval_required != Some(false) {
                return Err(Fail::precondition("这台设备还在等待批准，批准之后才能修改。"));
            }
            let title = if a.name.trim().is_empty() { String::new() } else { name(&a.name, 100)? };
            let given = Some(title.clone()).filter(|t| t.bytes().any(|c| c.is_ascii_alphanumeric()));
            self.api.command(Command::Approve { node: id.to_string(), name: given })?;
            self.change(|s, log| {
                joined(s, log, *id, p.code, Time::now());
                if let Some(x) = s.peers.get_mut(id) {
                    x.title = if title == p.name { String::new() } else { title };
                }
                log.add("peer.approve", id, &[("name", &p.name)]);
                Ok(())
            })?;
            return ok(&self.one_peer(id)?);
        };
        let p = self.st.peers.get(id).cloned().unwrap_or_default();
        let title = if p.title.is_empty() { m.member.name.clone() } else { p.title.clone() };
        let old = json!({"name": title, "ssh_enabled": false, "login_expiration_enabled": p.login_expiration, "inactivity_expiration_enabled": p.inactivity_expiration});
        let e: EditPeer = self.merge(&old, &[])?;
        if e.ssh_enabled {
            return Err(Fail::new(501, "WWG 没有内置 SSH。"));
        }
        if e.ipv6.is_some_and(|a| a != m.member.ip6) {
            return Err(Fail::invalid("设备的 IPv6 地址由它的身份算出，不能修改。"));
        }
        let new = name(&e.name, 100)?;
        if new != title {
            self.rename(m, &members, &new)?;
        }
        if let Some(ip4) = e.ip.filter(|a| Some(*a) != m.member.ip4) {
            self.api.command(Command::SetIp { node: id.to_string(), ip4 })?;
        }
        self.change(|s, log| {
            let p = s.peers.get_mut(id).ok_or_else(|| Fail::missing("这台设备"))?;
            if new != title {
                p.title.clone_from(&new);
                log.add("peer.rename", id, &[("name", &new), ("old_name", &title)]);
            }
            if let Some(a) = e.ip.filter(|a| Some(*a) != m.member.ip4) {
                log.add("peer.ip.update", id, &[("ip", &a.to_string())]);
            }
            for (now, new, on, off) in [
                (&mut p.login_expiration, e.login_expiration_enabled, "peer.login.expiration.enable", "peer.login.expiration.disable"),
                (&mut p.inactivity_expiration, e.inactivity_expiration_enabled, "peer.inactivity.expiration.enable", "peer.inactivity.expiration.disable"),
            ] {
                if *now != new {
                    *now = new;
                    log.add(if new { on } else { off }, id, &[("name", &title)]);
                }
            }
            if let Some(h) = e.approval_required.filter(|h| *h != p.held) {
                p.held = h;
                log.add(if h { "peer.approval.revoke" } else { "peer.approve" }, id, &[("name", &title)]);
            }
            Ok(())
        })?;
        self.api.nudge();
        ok(&self.one_peer(id)?)
    }
    /// 成员名只能用小写字母、数字和短横线，也就是设备域名。中文名称只显示在控制台里，成员名不变。
    fn rename(&self, m: &MemberInfo, all: &[MemberInfo], new: &str) -> Result<()> {
        let words: Vec<&str> = new.split(|c: char| !c.is_ascii_alphanumeric()).filter(|w| !w.is_empty()).collect();
        let base = words.join("-").to_ascii_lowercase();
        if base.is_empty() || !new.is_ascii() || base == m.member.name {
            return Ok(());
        }
        let taken = |n: &str| all.iter().any(|x| x.member.id != m.member.id && x.member.name == n);
        let mut label = base.clone();
        if taken(&label) {
            if self.st.settings.peer_hostname_collision_rejected {
                return Err(Fail::conflict(format!("名称 {label} 已有别的设备使用。")));
            }
            let short = &base[..base.len().min(56)];
            label = (2..).map(|i| format!("{short}-{i}")).find(|n| !taken(n)).expect("总有没用过的编号");
        }
        self.api.command(Command::Rename { node: m.member.id.to_string(), name: label }).map(drop)
    }

    /// 移出网络，再从状态里去掉。
    pub(super) fn kick(&self, ids: &[NodeId]) -> Result<()> {
        if ids.is_empty() {
            return Ok(());
        }
        let names = self.names()?;
        self.api.command(Command::Kick { nodes: ids.iter().map(NodeId::to_string).collect() })?;
        self.change(|s, log| {
            for id in ids {
                forget(s, id);
                log.add("user.peer.delete", id, &[("name", names.get(id).map_or("", |n| n))]);
            }
            Ok(())
        })
    }
    fn drop_peer(&self, id: &NodeId) -> Result<Option<Response>> {
        if !self.owns(id) {
            self.need("peers", Op::Delete)?;
        }
        if !self.st.peers.contains_key(id) {
            if !self.pending()?.iter().any(|p| p.id == *id) {
                return Err(Fail::missing("这台设备"));
            }
            self.api.command(Command::Reject { node: id.to_string() })?;
            return gone();
        }
        // 悄悄拿掉会让正在使用的人断网，所以先请管理员自己处理。
        let exit = self.st.exit_nodes.values().find(|x| x.peers.iter().any(|p| p.peer_id == *id)).map(|x| format!("出口“{}”", x.name));
        let net = self.st.networks.values().find(|n| n.routers.values().any(|r| r.peer == Some(*id))).map(|n| format!("内网“{}”的路由设备", n.name));
        let route = self.st.routes.values().find(|r| r.peer == Some(*id)).map(|r| format!("路由“{}”", r.network_id));
        if let Some(x) = exit.or(net).or(route) {
            return Err(Fail::precondition(format!("这台设备还在当{x}，请先从那里移除。")));
        }
        self.kick(&[*id])?;
        gone()
    }

    fn key(&self, id: &str) -> Result<&SetupKey> {
        self.st.setup_keys.get(id).filter(|k| k.user.is_empty()).ok_or_else(|| Fail::missing("这张安装密钥"))
    }
    fn new_code(&self, secs: i64, once: bool, max: u32, approve: bool) -> Result<wwg_control::CodeInfo> {
        let c = Command::NewCode { minutes: (secs / 60) as u32, once, max: Some(max), approve, tags: vec![], note: "控制台".into() };
        match self.api.command(c)? {
            Reply::Code { code } => Ok(code),
            r => Err(odd(r)),
        }
    }
    /// 存不下来就把控制器里的也作废，不留下没人知道的加入码。
    fn keep_key(&self, id: &str, k: SetupKey, code: &wwg_control::CodeInfo) -> Result<()> {
        let done = self.change(|s, log| {
            groups_exist(s, &k.auto_groups)?;
            if k.user.is_empty() {
                log.add("setupkey.add", id, &[("name", &k.name), ("type", if k.reusable { "reusable" } else { "one-off" })]);
            }
            s.setup_keys.insert(id.into(), k);
            Ok(())
        });
        if done.is_err() {
            let _ = self.api.backend.command(Command::DropCode { id: code.id });
        }
        self.api.nudge();
        done
    }
    fn add_key(&self) -> Result<Option<Response>> {
        self.need("setup_keys", Op::Create)?;
        let n: NewKey = self.body()?;
        let reusable = match n.kind.as_str() {
            "reusable" => true,
            "one-off" => false,
            _ => return Err(Fail::invalid("type 应是 one-off 或 reusable。")),
        };
        let title = name(&n.name, 100)?;
        if !(DAY..=365 * DAY).contains(&n.expires_in) {
            return Err(Fail::invalid("安装密钥的有效期应在 1 天到 365 天之间。"));
        }
        groups_exist(&self.st, &n.auto_groups)?;
        let limit = if reusable { n.usage_limit } else { 1 };
        let approve = !self.st.settings.extra.peer_approval_enabled;
        let (id, code) = (new_id(), self.new_code(n.expires_in, !reusable, limit, approve)?);
        let expires = Time::now().plus_secs(n.expires_in);
        let k = SetupKey {
            auto_groups: n.auto_groups,
            ephemeral: n.ephemeral,
            labels: n.allow_extra_dns_labels,
            approve,
            ..key(&title, &code, expires, limit, reusable)
        };
        let mut v = key_json(&id, &k);
        self.keep_key(&id, k, &code)?;
        v["key"] = code.code.clone().into();
        ok(&v)
    }
    fn revoke(&self, k: &SetupKey) -> Result<()> {
        if k.live {
            // 已经用完或过期的，控制器那边可能早就没有了。
            match self.api.backend.command(Command::DropCode { id: k.code }) {
                Reply::Error { message } if k.state(Time::now()) == "valid" => return Err(Fail::invalid(format!("{message}。"))),
                _ => {}
            }
        }
        Ok(())
    }
    fn edit_key(&self, id: &str) -> Result<Option<Response>> {
        #[derive(Deserialize)]
        struct Edit {
            revoked: bool,
            auto_groups: Vec<String>,
        }
        self.need("setup_keys", Op::Update)?;
        let k = self.key(id)?;
        let e: Edit = self.merge(&json!({"revoked": k.revoked, "auto_groups": k.auto_groups}), &[])?;
        if k.revoked && !e.revoked {
            return Err(Fail::invalid("作废的安装密钥不能恢复，请新建一张。"));
        }
        groups_exist(&self.st, &e.auto_groups)?;
        if e.revoked && !k.revoked {
            self.revoke(k)?;
        }
        let new = self.change(|s, log| {
            groups_exist(s, &e.auto_groups)?;
            let names: HashMap<&String, &String> = s.groups.iter().map(|g| (g.0, &g.1.name)).collect();
            let k = s.setup_keys.get_mut(id).ok_or_else(|| Fail::missing("这张安装密钥"))?;
            for (code, a, b) in [("setupkey.group.add", &e.auto_groups, &k.auto_groups), ("setupkey.group.delete", &k.auto_groups, &e.auto_groups)] {
                for g in a.iter().filter(|g| !b.contains(g)) {
                    log.add(code, id, &[("group", names.get(g).map_or("", |n| n)), ("group_id", g), ("setupkey", &k.name)]);
                }
            }
            if e.revoked && !k.revoked {
                log.add("setupkey.revoke", id, &[("name", &k.name)]);
                (k.revoked, k.live) = (true, false);
            }
            (k.auto_groups, k.updated_at) = (e.auto_groups, Time::now());
            Ok(k.clone())
        })?;
        ok(&key_json(id, &new))
    }

    /// 各设备显示的名称。
    fn names(&self) -> Result<HashMap<NodeId, String>> {
        self.api.names(&self.st)
    }
    fn put_group(&self, id: &str, e: EditGroup, new: bool) -> Result<Option<Response>> {
        let title = name(&e.name, 100)?;
        let names = self.names()?;
        self.change(|s, log| {
            let old = s.groups.get(id).cloned().unwrap_or_default();
            if old.name == ALL || (title.eq_ignore_ascii_case(ALL)) {
                return Err(Fail::invalid("All 组包含全部设备，不能修改，也不能再建同名的。"));
            }
            if s.groups.iter().any(|g| g.0 != id && g.1.name == title) {
                return Err(Fail::conflict(format!("已经有名为“{title}”的组。")));
            }
            e.peers.iter().try_for_each(|p| peer_exists(s, p))?;
            let resources: BTreeSet<Resource> = e.resources.iter().map(|r| super::nets::find_resource(s, r)).collect::<Result<_>>()?;
            log.add(if new { "group.add" } else { "group.update" }, id, &[("name", &title)]);
            if !new {
                let changed =
                    e.peers.difference(&old.peers).map(|p| ("peer.group.add", p)).chain(old.peers.difference(&e.peers).map(|p| ("peer.group.delete", p)));
                for (code, p) in changed {
                    log.add(code, p, &[("group", &title), ("group_id", id), ("peer", names.get(p).map_or("", |n| n))]);
                }
            }
            s.groups.insert(id.into(), Group { name: title.clone(), peers: e.peers, resources, jwt: old.jwt });
            Ok(())
        })?;
        ok(&group_json(&self.fresh(), id, &names))
    }
}

fn key(name: &str, code: &wwg_control::CodeInfo, expires: Time, limit: u32, reusable: bool) -> SetupKey {
    let now = Time::now();
    // 加入码开头是控制器的编号，每张都一样，所以用结尾的几位来辨认。
    let tail: String = code.code.chars().rev().take(5).collect::<Vec<_>>().into_iter().rev().collect();
    SetupKey {
        code: code.id,
        mask: format!("****{tail}"),
        name: name.into(),
        reusable,
        expires,
        revoked: false,
        used: 0,
        last_used: Time::NEVER,
        auto_groups: vec![],
        created_at: now,
        updated_at: now,
        usage_limit: limit,
        ephemeral: false,
        labels: false,
        user: String::new(),
        approve: true,
        live: true,
    }
}
fn key_json(id: &str, k: &SetupKey) -> Value {
    let state = k.state(Time::now());
    json!({
        "id": id, "key": k.mask, "name": k.name, "expires": k.expires, "type": if k.reusable { "reusable" } else { "one-off" },
        "valid": state == "valid", "revoked": k.revoked, "used_times": k.used, "last_used": k.last_used, "state": state,
        "auto_groups": k.auto_groups, "updated_at": k.updated_at, "usage_limit": k.usage_limit, "ephemeral": k.ephemeral, "allow_extra_dns_labels": k.labels,
    })
}
fn group_json(st: &State, id: &str, names: &HashMap<NodeId, String>) -> Value {
    let g = &st.groups[id];
    let show = |p: &NodeId| json!({"id": p, "name": names.get(p).map_or("", |n| n)});
    let mut v = group_min(st, id).expect("刚刚取到");
    v["peers"] = if g.name == ALL { st.peers.keys().map(show).collect() } else { g.peers.iter().map(show).collect() };
    v["resources"] = json!(g.resources);
    v
}
/// 组还在被谁使用。
fn used(s: &State, id: &str) -> Option<String> {
    let has = |v: &[String]| v.iter().any(|g| g == id);
    let some = |v: &Option<Vec<String>>| v.as_deref().is_some_and(has);
    let policy = s.policies.values().find(|p| p.rules.iter().any(|r| has(&r.sources) || has(&r.destinations))).map(|p| format!("策略“{}”", p.name));
    let route = || {
        let r = s.routes.values().find(|r| has(&r.groups) || some(&r.peer_groups) || some(&r.access_control_groups));
        r.map(|r| format!("路由“{}”", r.network_id))
    };
    let router = || s.networks.values().find(|n| n.routers.values().any(|r| some(&r.peer_groups))).map(|n| format!("内网“{}”", n.name));
    let table = || s.exit_routes.values().find(|r| has(&r.groups)).map(|r| format!("出口路由表“{}”", r.name));
    let dns = || s.nameservers.values().find(|n| has(&n.groups)).map(|n| format!("域名服务器“{}”", n.name));
    let zone = || s.zones.values().find(|z| has(&z.distribution_groups)).map(|z| format!("域名区“{}”", z.name));
    let key = || s.setup_keys.values().find(|k| k.state(Time::now()) == "valid" && has(&k.auto_groups)).map(|k| format!("安装密钥“{}”", k.name));
    let user = || s.users.values().find(|u| has(&u.auto_groups)).map(|u| format!("用户“{}”", u.name));
    let invite = || s.invites.values().find(|i| has(&i.auto_groups)).map(|i| format!("给 {} 的邀请", i.email));
    let all = [&s.dns.disabled_management_groups, &s.settings.ipv6_enabled_groups, &s.settings.extra.network_traffic_logs_groups];
    let set = || all.iter().any(|g| has(g)).then(|| "账号设置".to_string());
    policy.or_else(route).or_else(router).or_else(table).or_else(dns).or_else(zone).or_else(key).or_else(user).or_else(invite).or_else(set)
}
