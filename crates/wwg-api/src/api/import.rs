//! 第一次建立管理员时，把命令行里早先批准过的内网、出口和 DNS 带进来。
//! 建立之后一切以控制台为准；不带进来的话，已有的访问会突然中断。

use crate::model::*;
use crate::plan::place;
use crate::util::new_id;
use std::collections::BTreeMap;
use wwg_control::MemberInfo;
use wwg_crypto::NodeId;

/// NetBird 对新路由器的默认优先级。
const METRIC: u32 = 9999;

pub(super) fn import(st: &mut State, members: &[MemberInfo], net: &wwg_control::Settings) {
    let Some(all) = st.groups.iter().find(|g| g.1.name == ALL).map(|g| g.0.clone()) else { return };
    let accept = |name: &str, to: Result<String, Resource>| Rule {
        id: new_id(),
        name: name.into(),
        description: String::new(),
        enabled: true,
        action: Action::Accept,
        bidirectional: false,
        protocol: Protocol::All,
        ports: vec![],
        port_ranges: vec![],
        sources: vec![all.clone()],
        source: None,
        destinations: to.as_ref().ok().cloned().into_iter().collect(),
        destination: to.err(),
    };
    let policy = |name: &str, rules| Policy {
        name: name.into(),
        description: "启用控制台之前在命令行里批准的".into(),
        enabled: true,
        source_posture_checks: vec![],
        rules,
    };

    // 几台设备都提供的网段合成一个网络，互为备用。
    let mut nets: BTreeMap<String, Vec<&MemberInfo>> = BTreeMap::new();
    for m in members {
        for r in &m.member.routes {
            nets.entry(r.to_string()).or_default().push(m);
        }
    }
    let mut groups: BTreeMap<Vec<NodeId>, (String, Vec<String>)> = BTreeMap::new();
    for (net, by) in nets {
        let names = by.iter().map(|m| &m.member.name[..]).collect::<Vec<_>>().join("、");
        groups.entry(by.iter().map(|m| m.member.id).collect()).or_insert_with(|| (names, vec![])).1.push(net);
    }
    let mut lans = Group { name: "内网".into(), ..Default::default() };
    for (by, (names, nets)) in groups {
        let resource = |address: String| NetResource { name: address.clone(), description: String::new(), address, enabled: true };
        let resources: BTreeMap<_, _> = nets.into_iter().map(|n| (new_id(), resource(n))).collect();
        let kind = |r: &NetResource| place(&r.address).map_or(Kind::Subnet, |p| p.0);
        lans.resources.extend(resources.iter().map(|(id, r)| Resource { id: id.clone(), kind: kind(r) }));
        let router = |peer| Router { peer: Some(peer), peer_groups: None, metric: METRIC, masquerade: true, enabled: true };
        let routers = by.into_iter().map(|p| (new_id(), router(p))).collect();
        let name = format!("{names} 的内网").chars().take(100).collect();
        st.networks.insert(new_id(), Network { name, description: String::new(), resources, routers });
    }
    if !lans.resources.is_empty() {
        let id = new_id();
        st.groups.insert(id.clone(), lans);
        st.policies.insert(new_id(), policy("访问内网", vec![accept("访问内网", Ok(id))]));
    }

    let mut rules = vec![];
    for m in members.iter().filter(|m| m.member.exit.any()) {
        let (id, name) = (new_id(), m.member.name.clone());
        rules.push(accept(&name, Err(Resource { id: id.clone(), kind: Kind::ExitNode })));
        let peers = vec![ExitPeer { peer_id: m.member.id, metric: METRIC, enabled: true }];
        st.exit_nodes.insert(id, ExitNode { name, description: String::new(), enabled: true, auto_apply: false, peers });
    }
    if !rules.is_empty() {
        st.policies.insert(new_id(), policy("使用出口", rules));
    }

    let servers: Vec<_> = net.dns.iter().map(|ip| Nameserver { ip: *ip, ns_type: "udp".into(), port: 53 }).collect();
    if !servers.is_empty() {
        let set = |name: &str, domains: Vec<String>| NameserverGroup {
            name: name.into(),
            description: String::new(),
            nameservers: servers.clone(),
            enabled: true,
            groups: vec![all.clone()],
            primary: domains.is_empty(),
            search_domains_enabled: !domains.is_empty(),
            domains,
        };
        st.nameservers.insert(new_id(), set("默认 DNS", vec![]));
        if !net.search.is_empty() {
            st.nameservers.insert(new_id(), set("搜索域", net.search.clone()));
        }
    }
}
