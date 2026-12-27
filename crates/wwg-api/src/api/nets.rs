//! 策略、合规检查、内网、路由、出口、出口路由表、DNS，以及 WWG 自己的设置。

use super::*;
use crate::plan::{domain, place};
use crate::util::new_id;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use wwg_base::{NOT_PUBLIC, Prefix};
use wwg_control::view::{PATH, RecordType, Target};
use wwg_control::{Address, Carrier};

type Of<T> = BTreeMap<String, T>;
/// 一份 CA 证书最长这么多字节。
const PEM: usize = 8 << 10;
/// 一类对象的增删改查所需的全部差别。
struct Kindred<T: 'static> {
    module: &'static str,
    /// 出错时怎么称呼它。
    what: &'static str,
    codes: [&'static str; 3],
    table: fn(&State) -> &Of<T>,
    edit: fn(&mut State) -> &mut Of<T>,
    /// 核对并整理。编号是正在建立或修改的那一个。
    check: fn(&State, &str, &mut T) -> Result<()>,
    title: fn(&T) -> &str,
    show: fn(&State, &str, &T) -> Value,
    /// 还在被谁使用，用着就不能删。
    used: fn(&State, &str) -> Option<String>,
    pairs: &'static [[&'static str; 2]],
}
fn free(_: &State, _: &str) -> Option<String> {
    None
}
fn plain<T: Serialize>(_: &State, id: &str, v: &T) -> Value {
    with_id(id, v)
}

const POLICIES: Kindred<Policy> = Kindred {
    module: "policies",
    what: "这条策略",
    codes: ["policy.add", "policy.update", "policy.delete"],
    table: |s| &s.policies,
    edit: |s| &mut s.policies,
    check: check_policy,
    title: |p| &p.name,
    show: |s, id, p| policy_json(s, id, p),
    used: free,
    pairs: &[],
};
const POSTURE: Kindred<PostureCheck> = Kindred {
    module: "posture_checks",
    what: "这项合规检查",
    codes: ["posture.check.create", "posture.check.update", "posture.check.delete"],
    table: |s| &s.posture_checks,
    edit: |s| &mut s.posture_checks,
    check: check_posture,
    title: |p| &p.name,
    show: plain,
    used: |s, id| s.policies.values().find(|p| p.source_posture_checks.iter().any(|c| c == id)).map(|p| format!("策略“{}”", p.name)),
    pairs: &[],
};
const ROUTES: Kindred<Route> = Kindred {
    module: "routes",
    what: "这条路由",
    codes: ["route.add", "route.update", "route.delete"],
    table: |s| &s.routes,
    edit: |s| &mut s.routes,
    check: check_route,
    title: |r| &r.network_id,
    show: |_, id, r| {
        let mut v = with_id(id, r);
        let kind = r.network.map_or("Domain", |p| if p.is_ipv4() { "IPv4" } else { "IPv6" });
        v["network_type"] = kind.into();
        v
    },
    used: free,
    pairs: &[["peer", "peer_groups"], ["network", "domains"]],
};
const EXITS: Kindred<ExitNode> = Kindred {
    module: "exit_nodes",
    what: "这个出口",
    codes: ["exit.node.create", "exit.node.update", "exit.node.delete"],
    table: |s| &s.exit_nodes,
    edit: |s| &mut s.exit_nodes,
    check: check_exit,
    title: |x| &x.name,
    show: plain,
    used: |s, id| {
        let table = s.exit_routes.values().find(|r| r.via == id).map(|r| format!("出口路由表“{}”", r.name));
        table.or_else(|| named_in_policy(s, id))
    },
    pairs: &[],
};
const TABLES: Kindred<ExitRoute> = Kindred {
    module: "exit_routes",
    what: "这份出口路由表",
    codes: ["wwg.exit.route.create", "wwg.exit.route.update", "wwg.exit.route.delete"],
    table: |s| &s.exit_routes,
    edit: |s| &mut s.exit_routes,
    check: check_table,
    title: |r| &r.name,
    show: plain,
    used: free,
    pairs: &[],
};
const SERVERS: Kindred<NameserverGroup> = Kindred {
    module: "nameservers",
    what: "这组域名服务器",
    codes: ["nameserver.group.add", "nameserver.group.update", "nameserver.group.delete"],
    table: |s| &s.nameservers,
    edit: |s| &mut s.nameservers,
    check: check_servers,
    title: |n| &n.name,
    show: plain,
    used: free,
    pairs: &[],
};
const ZONES: Kindred<Zone> = Kindred {
    module: "dns",
    what: "这个域名区",
    codes: ["dns.zone.create", "dns.zone.update", "dns.zone.delete"],
    table: |s| &s.zones,
    edit: |s| &mut s.zones,
    check: check_zone,
    title: |z| &z.name,
    show: |_, id, z| {
        let mut v = with_id(id, z);
        v["records"] = z.records.iter().map(|(id, r)| with_id(id, r)).collect();
        v
    },
    used: free,
    pairs: &[],
};

impl Ctx<'_> {
    pub(super) fn nets(&self, method: &str, path: &[&str]) -> Result<Option<Response>> {
        match path {
            ["policies", rest @ ..] => self.crud(&POLICIES, method, rest),
            ["posture-checks", rest @ ..] => {
                self.geo_ready()?;
                self.crud(&POSTURE, method, rest)
            }
            ["routes", rest @ ..] => {
                self.need("routes", Op::Read)?;
                // 设备自己的地址段只有控制器知道，所以在这里核对，不在 `check_route` 里。
                let v: Value = serde_json::from_slice(&self.req.body).unwrap_or_default();
                if let Some(p) = v["network"].as_str().and_then(|p| p.parse::<Prefix>().ok()).filter(|p| !p.is_default()) {
                    self.routable(&p)?;
                }
                self.crud(&ROUTES, method, rest)
            }
            ["exit-nodes", rest @ ..] => self.crud(&EXITS, method, rest),
            ["wwg", "exit-routes", rest @ ..] => self.crud(&TABLES, method, rest),
            ["dns", "nameservers", rest @ ..] => self.crud(&SERVERS, method, rest),
            ["dns", "zones", zone, "records", rest @ ..] => self.records(zone, method, rest),
            ["dns", "zones", rest @ ..] => self.crud(&ZONES, method, rest),
            ["dns", "settings"] => self.dns_settings(method),
            ["networks", rest @ ..] => self.networks(method, rest),
            ["wwg", "settings"] => self.settings(method),
            ["wwg", "rotate"] if method == "POST" => {
                self.need("settings", Op::Update)?;
                self.api.command(Command::Rotate)?;
                self.change(|s, log| {
                    s.last_rotated = Time::now();
                    log.add("wwg.key.rotate", &s.id, &[]);
                    Ok(())
                })?;
                ok(&self.wwg_settings()?)
            }
            _ => Ok(None),
        }
    }

    fn crud<T: Clone + PartialEq + Serialize + DeserializeOwned>(&self, k: &Kindred<T>, method: &str, rest: &[&str]) -> Result<Option<Response>> {
        let op = match (method, rest) {
            ("GET", [] | [_]) => Op::Read,
            ("POST", []) => Op::Create,
            ("PUT", [_]) => Op::Update,
            ("DELETE", [_]) => Op::Delete,
            _ => return Ok(None),
        };
        self.need(k.module, op)?;
        let missing = || Fail::missing(k.what);
        let id = rest.first().map_or_else(new_id, |s| s.to_string());
        match op {
            Op::Read if rest.is_empty() => ok(&(k.table)(&self.st).iter().map(|(id, v)| (k.show)(&self.st, id, v)).collect::<Vec<_>>()),
            Op::Read => ok(&(k.show)(&self.st, &id, (k.table)(&self.st).get(&id).ok_or_else(missing)?)),
            Op::Delete => {
                self.change(|s, log| {
                    let v = (k.table)(s).get(&id).cloned().ok_or_else(missing)?;
                    if let Some(user) = (k.used)(s, &id) {
                        return Err(Fail::bad(format!("{}还在被{user}使用，请先从那里移除。", k.what)));
                    }
                    (k.edit)(s).remove(&id);
                    // 组里记着的同一个资源也去掉。
                    s.groups.values_mut().for_each(|g| g.resources.retain(|r| r.id != id));
                    log.add(k.codes[2], &id, &[("name", (k.title)(&v))]);
                    Ok(())
                })?;
                gone()
            }
            _ => {
                let new = op == Op::Create;
                let given: Option<T> = if new { Some(self.body()?) } else { None };
                self.change(|s, log| {
                    let mut v = match given {
                        Some(v) => v,
                        None => self.merge((k.table)(s).get(&id).ok_or_else(missing)?, k.pairs)?,
                    };
                    (k.check)(s, &id, &mut v)?;
                    log.add(k.codes[!new as usize], &id, &[("name", (k.title)(&v))]);
                    (k.edit)(s).insert(id.clone(), v);
                    Ok(())
                })?;
                let st = self.fresh();
                ok(&(k.show)(&st, &id, (k.table)(&st).get(&id).ok_or_else(missing)?))
            }
        }
    }

    fn dns_settings(&self, method: &str) -> Result<Option<Response>> {
        match method {
            "GET" => {
                self.need("dns", Op::Read)?;
                ok(&self.st.dns)
            }
            "PUT" => {
                self.need("dns", Op::Update)?;
                let new: DnsSettings = self.merge(&self.st.dns, &[])?;
                self.change(|s, log| {
                    groups_exist(s, &new.disabled_management_groups)?;
                    let (a, b) = (&s.dns.disabled_management_groups, &new.disabled_management_groups);
                    let on = b.iter().filter(|g| !a.contains(g)).map(|g| ("dns.setting.disabled.management.group.add", g));
                    for (code, g) in on.chain(a.iter().filter(|g| !b.contains(g)).map(|g| ("dns.setting.disabled.management.group.delete", g))) {
                        log.add(code, &s.id, &[("group", s.groups.get(g).map_or("", |g| &g.name)), ("group_id", g)]);
                    }
                    s.dns = new.clone();
                    Ok(())
                })?;
                ok(&self.fresh().dns)
            }
            _ => Ok(None),
        }
    }

    fn records(&self, zone: &str, method: &str, rest: &[&str]) -> Result<Option<Response>> {
        let missing = || Fail::missing("这条域名记录");
        let no_zone = || Fail::missing("这个域名区");
        let z = |s: &State| s.zones.get(zone).cloned().ok_or_else(no_zone);
        match (method, rest) {
            ("GET", _) => {
                self.need("dns", Op::Read)?;
                let z = z(&self.st)?;
                match rest {
                    [] => ok(&z.records.iter().map(|(id, r)| with_id(id, r)).collect::<Vec<_>>()),
                    [id] => ok(&with_id(id, z.records.get(*id).ok_or_else(missing)?)),
                    _ => Ok(None),
                }
            }
            ("POST", []) | ("PUT", [_]) => {
                let new = rest.is_empty();
                self.need("dns", if new { Op::Create } else { Op::Update })?;
                let id = rest.first().map_or_else(new_id, |s| s.to_string());
                let mut r: Record = if new { self.body()? } else { self.merge(z(&self.st)?.records.get(&id).ok_or_else(missing)?, &[])? };
                self.change(|s, log| {
                    let z = s.zones.get_mut(zone).ok_or_else(no_zone)?;
                    if !new && !z.records.contains_key(&id) {
                        return Err(missing());
                    }
                    check_record(z, &id, &mut r)?;
                    let code = if new { "dns.zone.record.create" } else { "dns.zone.record.update" };
                    log.add(code, &id, &[("name", &r.name), ("content", &r.content), ("zone", &z.name)]);
                    z.records.insert(id.clone(), r.clone());
                    Ok(())
                })?;
                ok(&with_id(&id, &r))
            }
            ("DELETE", [id]) => {
                self.need("dns", Op::Delete)?;
                self.change(|s, log| {
                    let z = s.zones.get_mut(zone).ok_or_else(no_zone)?;
                    let r = z.records.remove(*id).ok_or_else(missing)?;
                    log.add("dns.zone.record.delete", id, &[("name", &r.name), ("zone", &z.name)]);
                    Ok(())
                })?;
                gone()
            }
            _ => Ok(None),
        }
    }

    fn networks(&self, method: &str, rest: &[&str]) -> Result<Option<Response>> {
        let op = match method {
            "GET" => Op::Read,
            "POST" => Op::Create,
            "PUT" => Op::Update,
            "DELETE" => Op::Delete,
            _ => return Ok(None),
        };
        self.need("networks", op)?;
        let missing = || Fail::missing("这个内网");
        #[derive(Deserialize)]
        struct Edit {
            name: String,
            #[serde(default)]
            description: String,
        }
        match (op, rest) {
            (Op::Read, []) => ok(&self.st.networks.iter().map(|(id, n)| network_json(&self.st, id, n)).collect::<Vec<_>>()),
            (Op::Read, ["routers"]) => {
                let all = self.st.networks.values().flat_map(|n| &n.routers);
                ok(&all.map(|(id, r)| with_id(id, r)).collect::<Vec<_>>())
            }
            (Op::Read, [id]) => ok(&network_json(&self.st, id, self.st.networks.get(*id).ok_or_else(missing)?)),
            (Op::Create, []) | (Op::Update, [_]) => {
                let id = rest.first().map_or_else(new_id, |s| s.to_string());
                let e: Edit = match self.st.networks.get(&id) {
                    None if op == Op::Update => return Err(missing()),
                    None => self.body()?,
                    Some(n) => self.merge(&json!({"name": n.name, "description": n.description}), &[])?,
                };
                let title = name(&e.name, 100)?;
                self.change(|s, log| {
                    if s.networks.iter().any(|n| *n.0 != id && n.1.name == title) {
                        return Err(Fail::conflict(format!("已经有名为“{title}”的内网。")));
                    }
                    log.add(if op == Op::Create { "network.create" } else { "network.update" }, &id, &[("name", &title)]);
                    let n = s.networks.entry(id.clone()).or_default();
                    (n.name, n.description) = (title, e.description);
                    Ok(())
                })?;
                let st = self.fresh();
                ok(&network_json(&st, &id, st.networks.get(&id).ok_or_else(missing)?))
            }
            (Op::Delete, [id]) => {
                self.change(|s, log| {
                    let n = s.networks.get(*id).cloned().ok_or_else(missing)?;
                    if let Some(p) = n.resources.keys().find_map(|r| named_in_policy(s, r)) {
                        return Err(Fail::bad(format!("这个内网的资源还在被{p}使用，请先从那里移除。")));
                    }
                    for (rid, r) in &n.resources {
                        s.groups.values_mut().for_each(|g| g.resources.retain(|x| x.id != *rid));
                        log.add("network.resource.delete", rid, &[("name", &r.name), ("network_name", &n.name)]);
                    }
                    n.routers.keys().for_each(|r| log.add("network.router.delete", r, &[("network_name", &n.name)]));
                    s.networks.remove(*id);
                    log.add("network.delete", id, &[("name", &n.name)]);
                    Ok(())
                })?;
                gone()
            }
            (_, [id, "resources", rest @ ..]) => self.resources(op, id, rest),
            (_, [id, "routers", rest @ ..]) => self.routers(op, id, rest),
            _ => Ok(None),
        }
    }

    fn resources(&self, op: Op, net: &str, rest: &[&str]) -> Result<Option<Response>> {
        #[derive(Deserialize)]
        struct Edit {
            name: String,
            #[serde(default)]
            description: String,
            address: String,
            enabled: bool,
            groups: Vec<String>,
        }
        let n = self.st.networks.get(net).ok_or_else(|| Fail::missing("这个内网"))?;
        let missing = || Fail::missing("这个资源");
        match (op, rest) {
            (Op::Read, []) => ok(&n.resources.iter().map(|(id, r)| resource_json(&self.st, id, r)).collect::<Vec<_>>()),
            (Op::Read, [id]) => ok(&resource_json(&self.st, id, n.resources.get(*id).ok_or_else(missing)?)),
            (Op::Create, []) | (Op::Update, [_]) => {
                let id = rest.first().map_or_else(new_id, |s| s.to_string());
                let e: Edit = match n.resources.get(&id) {
                    None if op == Op::Update => return Err(missing()),
                    None => self.body()?,
                    Some(r) => {
                        let mut v = serde_json::to_value(r).expect("总能写成 JSON");
                        v["groups"] = json!(groups_with(&self.st, &id).collect::<Vec<_>>());
                        self.merge(&v, &[])?
                    }
                };
                let title = name(&e.name, 100)?;
                let (kind, to) = place(e.address.trim()).ok_or_else(|| Fail::invalid("地址应是 IP、网段（如 192.168.1.0/24）或域名（可以用 *. 开头）。"))?;
                let address = match (&to, kind) {
                    (Target::Net(p), Kind::Host) => p.addr.to_string(),
                    (Target::Net(p), _) => p.to_string(),
                    _ => e.address.trim().to_ascii_lowercase(),
                };
                if let Target::Net(p) = &to {
                    self.routable(p)?;
                }
                self.change(|s, log| {
                    groups_exist(s, &e.groups)?;
                    let n = s.networks.get_mut(net).ok_or_else(|| Fail::missing("这个内网"))?;
                    if n.resources.iter().any(|r| *r.0 != id && r.1.name == title) {
                        return Err(Fail::conflict(format!("这个内网里已经有名为“{title}”的资源。")));
                    }
                    let code = if op == Op::Create { "network.resource.create" } else { "network.resource.update" };
                    log.add(code, &id, &[("name", &title), ("address", &address), ("network_name", &n.name)]);
                    n.resources.insert(id.clone(), NetResource { name: title.clone(), description: e.description, address, enabled: e.enabled });
                    for (gid, g) in &mut s.groups {
                        let was = g.resources.iter().any(|r| r.id == id);
                        let will = e.groups.contains(gid);
                        g.resources.retain(|r| r.id != id);
                        if will {
                            g.resources.insert(Resource { id: id.clone(), kind });
                        }
                        if was != will {
                            log.add(if will { "resource.group.add" } else { "resource.group.delete" }, &id, &[("group", &g.name), ("group_id", gid)]);
                        }
                    }
                    // 策略里直接点名的，种类也跟着改。
                    let named = |r: &mut Option<Resource>| {
                        if let Some(r) = r.as_mut().filter(|r| r.id == id) {
                            r.kind = kind;
                        }
                    };
                    s.policies.values_mut().flat_map(|p| &mut p.rules).for_each(|r| named(&mut r.destination));
                    Ok(())
                })?;
                let st = self.fresh();
                ok(&resource_json(&st, &id, st.networks.get(net).and_then(|n| n.resources.get(&id)).ok_or_else(missing)?))
            }
            (Op::Delete, [id]) => {
                self.change(|s, log| {
                    if let Some(p) = named_in_policy(s, id) {
                        return Err(Fail::bad(format!("这个资源还在被{p}使用，请先从那里移除。")));
                    }
                    let n = s.networks.get_mut(net).ok_or_else(|| Fail::missing("这个内网"))?;
                    let r = n.resources.remove(*id).ok_or_else(missing)?;
                    log.add("network.resource.delete", id, &[("name", &r.name), ("network_name", &n.name)]);
                    s.groups.values_mut().for_each(|g| g.resources.retain(|x| x.id != *id));
                    Ok(())
                })?;
                gone()
            }
            _ => Ok(None),
        }
    }

    fn routers(&self, op: Op, net: &str, rest: &[&str]) -> Result<Option<Response>> {
        let n = self.st.networks.get(net).ok_or_else(|| Fail::missing("这个内网"))?;
        let missing = || Fail::missing("这台路由设备");
        match (op, rest) {
            (Op::Read, []) => ok(&n.routers.iter().map(|(id, r)| with_id(id, r)).collect::<Vec<_>>()),
            (Op::Read, [id]) => ok(&with_id(id, n.routers.get(*id).ok_or_else(missing)?)),
            (Op::Create, []) | (Op::Update, [_]) => {
                let id = rest.first().map_or_else(new_id, |s| s.to_string());
                let mut r: Router = match n.routers.get(&id) {
                    None if op == Op::Update => return Err(missing()),
                    None => self.body()?,
                    Some(r) => self.merge(r, &[["peer", "peer_groups"]])?,
                };
                self.change(|s, log| {
                    metric(r.metric)?;
                    one_or_groups(s, &r.peer, &mut r.peer_groups)?;
                    let n = s.networks.get_mut(net).ok_or_else(|| Fail::missing("这个内网"))?;
                    log.add(if op == Op::Create { "network.router.create" } else { "network.router.update" }, &id, &[("network_name", &n.name)]);
                    n.routers.insert(id.clone(), r.clone());
                    Ok(())
                })?;
                ok(&with_id(&id, &r))
            }
            (Op::Delete, [id]) => {
                self.change(|s, log| {
                    let n = s.networks.get_mut(net).ok_or_else(|| Fail::missing("这个内网"))?;
                    n.routers.remove(*id).ok_or_else(missing)?;
                    log.add("network.router.delete", id, &[("network_name", &n.name)]);
                    Ok(())
                })?;
                gone()
            }
            _ => Ok(None),
        }
    }

    /// 与设备地址段重叠的网段不能转发，否则成员之间会断。
    fn routable(&self, p: &Prefix) -> Result<()> {
        if p.is_default() {
            return Err(Fail::invalid("要转发全部流量，请用“出口”。"));
        }
        let Reply::Settings { settings } = self.api.command(Command::Settings)? else { return Ok(()) };
        if settings.pool.is_some_and(|x| x.overlaps(p)) {
            return Err(Fail::invalid(format!("{p} 与设备自己用的地址段重叠。")));
        }
        if p.addr.is_loopback() || p.addr.is_multicast() || p.addr.is_unspecified() {
            return Err(Fail::invalid(format!("{p} 是特殊用途的地址，不能转发。")));
        }
        Ok(())
    }

    fn wwg_settings(&self) -> Result<Value> {
        let Reply::Settings { settings: s } = self.api.command(Command::Settings)? else { return Err(Fail::internal("控制器没有给出设置。")) };
        let kinds: Vec<String> = s.carriers.iter().map(|c| c.to_string()).collect();
        let st = self.fresh();
        Ok(json!({
            "name": s.name, "fec": if s.fec { "auto" } else { "off" }, "carriers": {"kinds": kinds}, "addrs": s.addrs, "rotate_days": s.rotate_days,
            "last_rotated": if st.last_rotated.is_never() { st.created_at } else { st.last_rotated }, "version": env!("CARGO_PKG_VERSION"),
        }))
    }
    fn settings(&self, method: &str) -> Result<Option<Response>> {
        #[derive(Deserialize)]
        struct Carriers {
            kinds: Vec<Carrier>,
        }
        #[derive(Deserialize)]
        struct Edit {
            name: String,
            fec: String,
            carriers: Carriers,
            addrs: Vec<Address>,
            rotate_days: u32,
        }
        match method {
            "GET" => {
                self.need("settings", Op::Read)?;
                ok(&self.wwg_settings()?)
            }
            "PUT" => {
                self.need("settings", Op::Update)?;
                let e: Edit = self.merge(&self.wwg_settings()?, &[])?;
                let fec = match e.fec.as_str() {
                    "auto" => true,
                    "off" => false,
                    _ => return Err(Fail::invalid("fec 应是 auto 或 off。")),
                };
                let Reply::Settings { mut settings } = self.api.command(Command::Settings)? else {
                    return Err(Fail::internal("控制器没有给出设置。"));
                };
                (settings.name, settings.fec, settings.carriers) = (e.name, fec, e.carriers.kinds);
                (settings.addrs, settings.rotate_days) = (e.addrs, e.rotate_days);
                self.api.command(Command::Configure { settings })?;
                let mut log = Log::default();
                log.add("wwg.settings.update", &self.st.id, &[]);
                self.api.store.log(&self.who, log);
                ok(&self.wwg_settings()?)
            }
            _ => Ok(None),
        }
    }
}

/// 按编号找到资源并填上正确的种类。
pub(super) fn find_resource(s: &State, r: &Resource) -> Result<Resource> {
    let kind = if s.exit_nodes.contains_key(&r.id) {
        Some(Kind::ExitNode)
    } else {
        s.networks.values().find_map(|n| n.resources.get(&r.id)).and_then(|x| place(&x.address)).map(|x| x.0)
    };
    kind.map(|kind| Resource { id: r.id.clone(), kind }).ok_or_else(|| Fail::invalid(format!("没有编号为 {} 的资源。", r.id)))
}
fn groups_with<'a>(s: &'a State, resource: &'a str) -> impl Iterator<Item = &'a String> {
    s.groups.iter().filter(move |g| g.1.resources.iter().any(|r| r.id == resource)).map(|g| g.0)
}
/// 直接点名用到它的策略。
fn named_in_policy(s: &State, id: &str) -> Option<String> {
    let p = s.policies.values().find(|p| p.rules.iter().any(|r| r.destination.as_ref().is_some_and(|d| d.id == id)));
    p.map(|p| format!("策略“{}”", p.name))
}
fn resource_json(s: &State, id: &str, r: &NetResource) -> Value {
    let mut v = with_id(id, r);
    v["type"] = json!(place(&r.address).map(|p| p.0));
    v["groups"] = groups_with(s, id).filter_map(|g| group_min(s, g)).collect();
    v
}
fn network_json(s: &State, id: &str, n: &Network) -> Value {
    let mut routers: BTreeSet<NodeId> = n.routers.values().filter_map(|r| r.peer).collect();
    for g in n.routers.values().filter_map(|r| r.peer_groups.as_ref()).flatten().filter_map(|g| s.groups.get(g)) {
        if g.name == ALL { routers.extend(s.peers.keys()) } else { routers.extend(&g.peers) }
    }
    let groups: BTreeSet<&String> = n.resources.keys().flat_map(|r| groups_with(s, r)).collect();
    let uses = |r: &Rule| r.destination.as_ref().is_some_and(|d| n.resources.contains_key(&d.id)) || r.destinations.iter().any(|g| groups.contains(g));
    let policies: Vec<&String> = s.policies.iter().filter(|p| p.1.rules.iter().any(uses)).map(|p| p.0).collect();
    json!({
        "id": id, "name": n.name, "description": n.description, "routers": n.routers.keys().collect::<Vec<_>>(), "routing_peers_count": routers.len(),
        "resources": n.resources.keys().collect::<Vec<_>>(), "policies": policies,
    })
}
fn policy_json(s: &State, id: &str, p: &Policy) -> Value {
    let mut v = with_id(id, p);
    for (r, out) in p.rules.iter().zip(v["rules"].as_array_mut().into_iter().flatten()) {
        for (k, ids) in [("sources", &r.sources), ("destinations", &r.destinations)] {
            if !ids.is_empty() {
                out[k] = ids.iter().filter_map(|g| group_min(s, g)).collect();
            }
        }
    }
    v
}

fn check_policy(s: &State, _: &str, p: &mut Policy) -> Result<()> {
    p.name = name(&p.name, 100)?;
    if p.rules.is_empty() || p.rules.len() > 100 {
        return Err(Fail::invalid("一条策略应有 1 到 100 条规则。"));
    }
    if let Some(c) = p.source_posture_checks.iter().find(|c| !s.posture_checks.contains_key(*c)) {
        return Err(Fail::invalid(format!("没有编号为 {c} 的合规检查。")));
    }
    let only = p.rules.len() == 1;
    for r in &mut p.rules {
        if r.id.is_empty() {
            r.id = new_id();
        }
        if r.protocol == Protocol::Ssh {
            return Err(Fail::new(501, "WWG 没有内置 SSH。要放行系统自带的 SSH，请用 TCP 端口 22。"));
        }
        groups_exist(s, &r.sources)?;
        groups_exist(s, &r.destinations)?;
        if let Some(x) = &r.source {
            if x.kind != Kind::Peer {
                return Err(Fail::invalid("来源只能是组或设备。"));
            }
            peer_exists(s, &x.id.parse().map_err(|_| Fail::invalid("来源的设备编号不对。"))?)?;
        }
        if let Some(x) = &mut r.destination {
            if x.kind == Kind::Peer {
                peer_exists(s, &x.id.parse().map_err(|_| Fail::invalid("目的的设备编号不对。"))?)?;
            } else {
                *x = find_resource(s, x)?;
            }
            if x.kind == Kind::ExitNode && !only {
                return Err(Fail::invalid("目的是出口的策略只能有这一条规则。"));
            }
        }
        if r.sources.is_empty() == r.source.is_none() {
            return Err(Fail::invalid("每条规则的来源应是若干个组，或一台设备，不能都没有，也不能都有。"));
        }
        if r.destinations.is_empty() == r.destination.is_none() {
            return Err(Fail::invalid("每条规则的目的应是若干个组，或一个资源，不能都没有，也不能都有。"));
        }
        if !r.ports.is_empty() && !r.port_ranges.is_empty() {
            return Err(Fail::invalid("ports 和 port_ranges 只能写一个；单个端口也可以写成首尾相同的范围。"));
        }
        if !matches!(r.protocol, Protocol::Tcp | Protocol::Udp) && !(r.ports.is_empty() && r.port_ranges.is_empty()) {
            return Err(Fail::invalid("只有 TCP 和 UDP 能限定端口。"));
        }
        if let Some(x) = r.ports.iter().find(|x| x.parse::<u16>().ok().is_none_or(|x| x == 0)) {
            return Err(Fail::invalid(format!("{x} 不是端口号，应在 1 到 65535 之间。")));
        }
        if r.port_ranges.iter().any(|x| x.start == 0 || x.start > x.end) {
            return Err(Fail::invalid("端口范围应在 1 到 65535 之间，开头不能大于结尾。"));
        }
    }
    Ok(())
}
fn check_posture(_: &State, _: &str, p: &mut PostureCheck) -> Result<()> {
    p.name = name(&p.name, 100)?;
    if let Some(g) = &mut p.checks.geo_location_check {
        for l in &mut g.locations {
            (l.country_code, l.city_name) = (l.country_code.trim().to_ascii_uppercase(), l.city_name.trim().to_string());
            if l.country_code.len() != 2 || !l.country_code.bytes().all(|b| b.is_ascii_uppercase()) {
                return Err(Fail::invalid(format!("“{}”不是国家代码，应写成 DE 这样的两个字母。", l.country_code)));
            }
        }
        if g.locations.is_empty() {
            return Err(Fail::invalid("地区检查至少要有一个地区。"));
        }
    }
    if let Some(c) = &mut p.checks.process_check {
        if c.processes.is_empty() || c.processes.len() > 32 {
            return Err(Fail::invalid("进程检查应写 1 到 32 个程序。"));
        }
        for x in &mut c.processes {
            let unix = |s: &str| s.starts_with('/');
            let windows = |s: &str| matches!(s.as_bytes(), [a, b':', b'\\', ..] if a.is_ascii_alphabetic());
            for (s, full) in [(&mut x.linux_path, unix as fn(&str) -> bool), (&mut x.mac_path, unix), (&mut x.windows_path, windows)] {
                *s = s.trim().to_string();
                if !s.is_empty() && (!full(s) || s.len() > PATH || s.contains(char::is_control)) {
                    return Err(Fail::invalid(format!("“{s}”应是可执行文件的完整路径，不超过 {PATH} 个字节。")));
                }
            }
            if [&x.linux_path, &x.mac_path, &x.windows_path].iter().all(|s| s.is_empty()) {
                return Err(Fail::invalid("每个程序至少要写一个系统里的路径。"));
            }
        }
    }
    if let Some(c) = &p.checks.certificate_check {
        if c.ca_certificates.is_empty() || c.ca_certificates.len() > 10 {
            return Err(Fail::invalid("证书检查应填 1 到 10 份 CA 证书。"));
        }
        for (i, x) in c.ca_certificates.iter().enumerate() {
            if x.len() > PEM {
                return Err(Fail::invalid(format!("第 {} 份 CA 证书太长，每份不超过 {} KB。", i + 1, PEM >> 10)));
            }
            crate::certs::check(x).map_err(|e| Fail::invalid(format!("第 {} 份 CA 证书{e}。", i + 1)))?;
        }
    }
    // 认不出的检查项如果悄悄忽略，管理员会以为它在起作用。
    if let Some(k) = p.checks.other.keys().next() {
        return Err(Fail::new(501, format!("WWG 还不支持 {k} 这种检查。")));
    }
    let c = &p.checks;
    if *c == Checks::default() {
        return Err(Fail::invalid("至少要有一项检查。"));
    }
    let v = |v: &str| crate::plan::numbers(v).is_some() && v.trim().starts_with(|c: char| c.is_ascii_digit());
    let mut all = vec![];
    all.extend(c.nb_version_check.iter().map(|x| &x.min_version));
    if let Some(o) = &c.os_version_check {
        all.extend([&o.android, &o.darwin, &o.ios].into_iter().flatten().map(|x| &x.min_version));
        all.extend([&o.linux, &o.windows].into_iter().flatten().map(|x| &x.min_kernel_version));
    }
    if let Some(x) = all.into_iter().find(|x| !v(x)) {
        return Err(Fail::invalid(format!("“{x}”不是版本号，应写成 1.2.3 这样。")));
    }
    if c.peer_network_range_check.as_ref().is_some_and(|r| r.ranges.is_empty()) {
        return Err(Fail::invalid("网段检查至少要有一个网段。"));
    }
    Ok(())
}
/// 一台设备，或若干个组，只能是其中一种。
fn one_or_groups(s: &State, one: &Option<NodeId>, many: &mut Option<Vec<String>>) -> Result<()> {
    *many = many.take().filter(|g| !g.is_empty());
    match (one, &many) {
        (Some(p), None) => peer_exists(s, p),
        (None, Some(g)) => groups_exist(s, g),
        _ => Err(Fail::invalid("请指定一台设备（peer）或若干个组（peer_groups），只能选一种。")),
    }
}
fn check_route(s: &State, _: &str, r: &mut Route) -> Result<()> {
    r.network_id = name(&r.network_id, 40)?;
    metric(r.metric)?;
    one_or_groups(s, &r.peer, &mut r.peer_groups)?;
    groups_exist(s, &r.groups)?;
    r.access_control_groups = r.access_control_groups.take().filter(|g| !g.is_empty());
    groups_exist(s, r.access_control_groups.as_deref().unwrap_or_default())?;
    if r.groups.is_empty() {
        return Err(Fail::invalid("请至少选一个使用这条路由的组。"));
    }
    r.domains = r.domains.take().filter(|d| !d.is_empty());
    match (&r.network, &mut r.domains) {
        (Some(_), None) => {}
        (None, Some(d)) => {
            if d.len() > 32 || !d.iter().all(|d| domain(d, true)) {
                return Err(Fail::invalid("域名最多 32 个，而且要写完整，例如 example.com 或 *.example.com。"));
            }
            d.iter_mut().for_each(|d| d.make_ascii_lowercase());
        }
        _ => return Err(Fail::invalid("请指定网段（network）或域名（domains），只能选一种。")),
    }
    Ok(())
}
fn check_exit(s: &State, id: &str, x: &mut ExitNode) -> Result<()> {
    x.name = name(&x.name, 40)?;
    if s.exit_nodes.iter().any(|o| o.0 != id && o.1.name == x.name) {
        return Err(Fail::conflict(format!("已经有名为“{}”的出口。", x.name)));
    }
    if x.peers.is_empty() {
        return Err(Fail::invalid("出口至少要有一台设备。"));
    }
    let mut seen = BTreeSet::new();
    for p in &x.peers {
        metric(p.metric)?;
        peer_exists(s, &p.peer_id)?;
        let other = s.exit_nodes.iter().find(|o| o.0 != id && o.1.peers.iter().any(|q| q.peer_id == p.peer_id));
        if let Some(o) = other {
            return Err(Fail::invalid(format!("一台设备只能属于一个出口，它已经在“{}”里了。", o.1.name)));
        }
        if !seen.insert(p.peer_id) {
            return Err(Fail::invalid("同一台设备写了两次。"));
        }
    }
    Ok(())
}
fn check_table(s: &State, id: &str, r: &mut ExitRoute) -> Result<()> {
    r.name = name(&r.name, 100)?;
    groups_exist(s, &r.groups)?;
    if r.groups.is_empty() || r.networks.is_empty() || r.networks.len() > 10_000 {
        return Err(Fail::invalid("请至少选一个组、写一个网段；一份最多 10000 个网段。"));
    }
    if r.via != DIRECT && !s.exit_nodes.contains_key(&r.via) {
        return Err(Fail::invalid("via 应是出口的编号，或 direct（直连）。"));
    }
    r.networks.sort();
    r.networks.dedup();
    if let Some(p) = r.networks.iter().find(|p| p.is_default() || NOT_PUBLIC.iter().any(|x| x.covers(p))) {
        return Err(Fail::invalid(format!("{p} 不能写进出口路由表：只能是公网的网段，默认路由请用全局出口，内网请用“内网”。")));
    }
    let all = |ids: &[String]| ids.iter().any(|g| s.groups.get(g).is_some_and(|g| g.name == ALL));
    for o in s.exit_routes.iter().filter(|o| o.0 != id).map(|o| o.1) {
        let common = all(&o.groups) || all(&r.groups) || o.groups.iter().any(|g| r.groups.contains(g));
        if let Some(p) = o.networks.iter().find(|p| common && r.networks.binary_search(p).is_ok()) {
            return Err(Fail::invalid(format!("{p} 已经在“{}”里，而且两份用于同样的组。", o.name)));
        }
    }
    Ok(())
}
fn check_servers(s: &State, id: &str, n: &mut NameserverGroup) -> Result<()> {
    n.name = name(&n.name, 40)?;
    if s.nameservers.iter().any(|o| o.0 != id && o.1.name == n.name) {
        return Err(Fail::conflict(format!("已经有名为“{}”的域名服务器。", n.name)));
    }
    groups_exist(s, &n.groups)?;
    if n.groups.is_empty() {
        return Err(Fail::invalid("请至少选一个使用它的组。"));
    }
    if n.nameservers.is_empty() || n.nameservers.len() > 3 {
        return Err(Fail::invalid("一组应有 1 到 3 个服务器。"));
    }
    if n.nameservers.iter().any(|x| x.port == 0 || x.ip.is_unspecified() || x.ip.is_multicast() || x.ns_type != "udp") {
        return Err(Fail::invalid("服务器的地址、端口或类型不对，类型只能是 udp。"));
    }
    n.domains.iter_mut().for_each(|d| *d = d.trim().trim_end_matches('.').to_ascii_lowercase());
    match (n.primary, n.domains.is_empty()) {
        (true, false) => return Err(Fail::invalid("默认服务器负责全部域名，不能再写匹配的域名。")),
        (false, true) => return Err(Fail::invalid("请写出它负责的域名，或把它设为默认。")),
        _ => {}
    }
    if n.search_domains_enabled && n.domains.is_empty() {
        return Err(Fail::invalid("没有匹配的域名，不能用作搜索域。"));
    }
    // 内网常用单段的域名，例如 lan。
    if let Some(d) = n.domains.iter().find(|d| !domain(d, false) && !domain(&format!("{d}.x"), false)) {
        return Err(Fail::invalid(format!("“{d}”不是合法的域名。")));
    }
    Ok(())
}
fn check_zone(s: &State, id: &str, z: &mut Zone) -> Result<()> {
    z.name = name(&z.name, 255)?;
    z.domain = z.domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if !domain(&z.domain, false) {
        return Err(Fail::invalid("域名区的域名要写完整，至少两段，例如 corp.example。"));
    }
    if z.domain == s.settings.dns_domain {
        return Err(Fail::invalid("这个域名已经用作设备域名的后缀。"));
    }
    if s.zones.iter().any(|o| o.0 != id && o.1.domain == z.domain) {
        return Err(Fail::conflict(format!("已经有 {} 的域名区。", z.domain)));
    }
    groups_exist(s, &z.distribution_groups)?;
    if z.distribution_groups.is_empty() {
        return Err(Fail::invalid("请至少选一个使用它的组。"));
    }
    // 记录有自己的接口，这里不收；改了域名，原来的记录就要仍然在区里。
    z.records = s.zones.get(id).map(|o| o.records.clone()).unwrap_or_default();
    if let Some(r) = z.records.values().find(|r| !inside(&r.name, &z.domain)) {
        return Err(Fail::invalid(format!("记录 {} 不在新的域名之内，请先修改或删除它。", r.name)));
    }
    Ok(())
}
fn inside(name: &str, zone: &str) -> bool {
    name.strip_suffix(zone).is_some_and(|x| x.is_empty() || x.ends_with('.'))
}
fn check_record(z: &Zone, id: &str, r: &mut Record) -> Result<()> {
    r.name = r.name.trim().trim_end_matches('.').to_ascii_lowercase();
    r.content = r.content.trim().trim_end_matches('.').to_ascii_lowercase();
    if !domain(&r.name, true) || !inside(&r.name, &z.domain) {
        return Err(Fail::invalid(format!("记录的域名应是 {} 或它的下级。", z.domain)));
    }
    let fine = match r.kind {
        RecordType::A => r.content.parse::<std::net::Ipv4Addr>().is_ok(),
        RecordType::Aaaa => r.content.parse::<std::net::Ipv6Addr>().is_ok(),
        RecordType::Cname => domain(&r.content, false) && r.content != r.name,
    };
    if !fine {
        return Err(Fail::invalid("记录的内容不对：A 是 IPv4 地址，AAAA 是 IPv6 地址，CNAME 是另一个域名。"));
    }
    if r.ttl > 604_800 {
        return Err(Fail::invalid("TTL 最多 604800 秒（7 天）。"));
    }
    for o in z.records.iter().filter(|o| *o.0 != id && o.1.name == r.name).map(|o| o.1) {
        if o.kind == RecordType::Cname || r.kind == RecordType::Cname {
            return Err(Fail::conflict(format!("{} 已经有别的记录，CNAME 不能与其他记录并存。", r.name)));
        }
        if o.kind == r.kind && o.content == r.content {
            return Err(Fail::conflict("已经有一模一样的记录。"));
        }
    }
    Ok(())
}
