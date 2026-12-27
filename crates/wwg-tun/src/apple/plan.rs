//! 由配置和系统现有的路由算出要加哪些路由。
//!
//! macOS 没有策略路由，隧道的路由只能和系统的放在同一张表里，按最长前缀匹配。要让隧道优先，就加得比对方更具体：
//! 把一个网段拆成两半，各走隧道，原来的网段留给“不可达”。进程崩溃时隧道网卡消失，经它的两半随之消失，由“不可达”
//! 接住，不会改走原来的网络。单个地址拆不开，没有这层保护。
use super::table::Entry;
use crate::NetConf;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use wwg_base::{NOT_PUBLIC, Prefix};

/// 一条路由往哪里去。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Via {
    /// 进隧道，以哪个地址为来源；没有写时由系统选。
    Tun(Option<IpAddr>),
    /// 不可达，应用立即得到错误。
    Shut,
    /// 不进隧道，照本机原来的路由出去：网关，和网卡编号。
    Out(Option<IpAddr>, u32),
    /// 本机自己。
    Here,
}

const LINK_LOCAL: [Prefix; 2] = [Prefix::v4([169, 254, 0, 0], 16), Prefix::v6([0xfe80, 0], 10)];

/// 要加的路由。bound 里的只对来源是隧道网卡的有效，绑定了借来的地址的程序靠它走隧道。
///
/// 恶意的 DHCP 还能推送单个地址的路由，没有更具体的可加，只好把它换下来，不需要时再放回去。
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Plan {
    pub routes: BTreeMap<Prefix, Via>,
    pub bound: BTreeSet<Prefix>,
}

fn whole(v6: bool) -> Prefix {
    Prefix::new(if v6 { Ipv6Addr::UNSPECIFIED.into() } else { Ipv4Addr::UNSPECIFIED.into() }, 0)
}
fn single(p: &Prefix) -> bool {
    *p == Prefix::host(p.addr)
}
/// 拆成两半；单个地址拆不开。
fn halves(p: &Prefix) -> Option<[Prefix; 2]> {
    let (len, bit) = ((!single(p)).then_some(p.len + 1)?, p.len as u32);
    let upper = match p.addr {
        IpAddr::V4(a) => IpAddr::V4((a.to_bits() | 1 << (31 - bit)).into()),
        IpAddr::V6(a) => IpAddr::V6((a.to_bits() | 1 << (127 - bit)).into()),
    };
    Some([Prefix { addr: p.addr, len }, Prefix { addr: upper, len }])
}

/// 隧道要盖住的网段。从零开始的要逐层拆开，留下含全零地址的那一小段不盖。
///
/// 程序绑定了物理网卡时（承载就是），系统拿全零地址去查表，把查到的当作默认路由，再看它是不是经这张网卡。
/// 全零地址要是被隧道的路由盖住，绑定了网卡的就都连不出去。留下的 0.0.0.0/8 不会有人用；IPv6 要多拆两层，
/// 把 NAT64 的 64:ff9b::/96 也盖住。
fn spread(p: &Prefix) -> Vec<Prefix> {
    let last = if p.is_ipv4() { 8 } else { 10 };
    if !p.addr.is_unspecified() || p.len >= last {
        return vec![*p];
    }
    (p.len..last).map(|len| halves(&Prefix { addr: p.addr, len }).unwrap()[1]).collect()
}

/// others 是路由表里不属于本隧道的，不含只对某张网卡有效的。
///
/// 返回的路由里，与 others 有相同网段的（只会是单个地址，经网关）要把原来的换下来，见 [`Plan`]。
pub fn plan(c: &NetConf, others: &[Entry]) -> Plan {
    let mut out = Plan::default();
    for six in [false, true] {
        let mine = |p: &&Prefix| p.is_ipv4() != six && !p.is_default();
        let family = |a: &IpAddr| a.is_ipv4() != six;
        let within = |list: &[Prefix], p: &Prefix| list.iter().any(|x| x.covers(p));
        let others: Vec<&Entry> = others.iter().filter(|e| e.to.is_ipv4() != six).collect();
        let old = |p: &Prefix| others.iter().find(|e| e.to == *p);
        let addr = c.addrs.iter().map(|a| a.addr).find(family);
        let borrow = c.borrow.iter().copied().find(family);
        let has = addr.or(borrow).is_some();

        // 用户指定直连的，以及本机负责替别人转发的，都照系统原来的路由走；网络自己的地址段除外，它由控制器分配。
        let own = c.routes.iter().filter(|r| c.addrs.iter().any(|a| r.contains(a.addr))).copied();
        let own: Vec<Prefix> = own.chain(c.addrs.iter().map(|a| Prefix::new(a.addr, a.len))).filter(|p| mine(&p) && !single(p)).collect();
        let named = c.direct.iter().chain(c.forward.iter().map(|f| &f.to));
        let keep: Vec<Prefix> = named.filter(mine).filter(|p| !within(&own, p)).copied().collect();
        // 选用的内网与本机直连的网段相同时，直连的优先。
        let lan = c.exit.is_none_or(|e| e.lan);
        let near = |p: &Prefix| lan && old(p).is_some_and(|e| e.gate.is_none());
        let lans: Vec<Prefix> = c.routes.iter().filter(mine).filter(|r| !own.contains(r) && !keep.contains(r) && !near(r)).copied().collect();
        let exits: Vec<Prefix> = c.exits.iter().filter(mine).filter(|r| !own.contains(r) && !keep.contains(r) && !lans.contains(r)).copied().collect();

        // 借来的地址也在这张网卡上，去往成员和内网的要写明用自己的地址。
        let tun = if has { Via::Tun(borrow.and(addr)) } else { Via::Shut };
        let global = match c.exit {
            Some(e) if has && if six { e.v6 } else { e.v4 } => Some(Via::Tun(e.from[six as usize])),
            Some(_) if !c.fallback => Some(Via::Shut),
            _ => None,
        };

        let mut put = |p: &Prefix, via: Via, guard: bool| {
            let parts = halves(p).filter(|_| via != Via::Shut && (guard || old(p).is_some()));
            let Some(parts) = parts else {
                out.routes.insert(*p, via);
                return;
            };
            if guard {
                out.routes.entry(*p).or_insert(Via::Shut);
            }
            parts.iter().for_each(|x| _ = out.routes.insert(*x, via));
        };
        if let Some(via) = global {
            // 默认路由本身不动：别的程序和系统要靠它知道上网的网卡是哪张。
            spread(&whole(six)).iter().filter(|x| !within(&keep, x)).for_each(|x| put(x, via, !c.fallback));
        }
        // 从宽到窄，窄的覆盖同一网段的旧值。
        let mut all: Vec<_> = lans.iter().chain(&own).map(|p| (p, true)).chain(exits.iter().map(|p| (p, !c.fallback))).collect();
        all.sort_by_key(|x| x.0.len);
        all.iter().for_each(|(p, guard)| spread(p).iter().for_each(|p| put(p, tun, *guard)));

        // 系统的路由里比隧道的更具体、又不该优先的：DHCP 和路由通告能往里面加任意网段，把本该加密的流量引到本地。
        for e in &others {
            let p = &e.to;
            // 含全零地址的，要盖的部分都已经盖住了。
            let special = p.addr.is_unspecified() || p.addr.is_loopback() || p.addr.is_multicast() || LINK_LOCAL.iter().any(|x| x.covers(p));
            // 只含一个地址又直连的，是本机的和路由器的。
            if special || single(p) && e.gate.is_none() || within(&keep, p) {
                continue;
            }
            let near = e.gate.is_none() && lan;
            let via = if within(&own, p) {
                tun
            } else if within(&lans, p) {
                if near {
                    continue;
                }
                tun
            } else if let Some(via) = if within(&exits, p) { Some(tun) } else { global } {
                // 直连的公网地址段也是 DHCP 说了算的，不能算作直连。
                if near && within(&NOT_PUBLIC, p) {
                    continue;
                }
                via
            } else {
                continue;
            };
            for x in halves(p).map_or(vec![*p], |x| x.to_vec()) {
                if x == *p || old(&x).is_none() {
                    out.routes.entry(x).or_insert(via);
                }
            }
        }
        // 直连的网段若被隧道的路由盖住，要写明从哪里出去。
        for p in &keep {
            let hidden = out.routes.keys().filter(|x| x.covers(p)).map(|x| x.len).max();
            let best = others.iter().filter(|e| e.to.covers(p) && !e.dead()).max_by_key(|e| e.to.len);
            if let (Some(len), Some(e)) = (hidden, best)
                && len >= e.to.len
            {
                out.routes.insert(*p, Via::Out(e.gate, e.dev));
            }
        }
        out.routes.retain(|p, via| p.is_ipv4() == six || old(p).is_none_or(|e| single(p) && e.gate.is_some() && !matches!(via, Via::Out(..))));
        if borrow.is_some() {
            out.bound.insert(whole(six));
        }
        // 系统不会为点对点网卡的 IPv4 地址加本机路由，发给自己的包会进隧道。IPv6 的由系统加，记的却是隧道网卡，
        // 包照样进隧道，又不能换成别的：换了以后哪里都收不到。只好由读网卡的一方把它写回来。
        let all = c.addrs.iter().map(|a| a.addr).chain(c.borrow.iter().copied());
        out.routes.extend(all.filter(|a| !six && a.is_ipv4()).map(|a| (Prefix::host(a), Via::Here)));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Exit, Forward};

    fn p(s: &str) -> Prefix {
        s.parse().unwrap()
    }
    fn entry(to: &str, gate: &str, dev: u32) -> Entry {
        Entry { to: p(to), gate: gate.parse().ok(), dev, flags: 0 }
    }
    /// 家里的网络：经 192.168.1.1 上网，没有 IPv6。
    fn home() -> Vec<Entry> {
        vec![entry("0.0.0.0/0", "192.168.1.1", 4), entry("192.168.1.0/24", "", 4)]
    }
    fn conf() -> NetConf {
        NetConf { addrs: vec![p("100.64.0.2")], routes: vec![p("100.64.0.0/16")], mark: 1, ..Default::default() }
    }
    /// 按最长前缀找到的去向，隧道的路由和系统的放在一起；没有命中时为 None。alive：隧道网卡还在不在。
    fn go(x: &Plan, others: &[Entry], to: &str, alive: bool) -> Option<Via> {
        let to: IpAddr = to.parse().unwrap();
        let ours = x.routes.iter().filter(|r| alive || !matches!(r.1, Via::Tun(_))).map(|(p, v)| (*p, *v));
        let all = ours.chain(others.iter().map(|e| (e.to, Via::Out(e.gate, e.dev))));
        all.filter(|r| r.0.contains(to)).max_by_key(|r| r.0.len).map(|r| r.1)
    }
    const TUN: Option<Via> = Some(Via::Tun(None));
    const SHUT: Option<Via> = Some(Via::Shut);
    fn out() -> Option<Via> {
        Some(Via::Out(Some([192, 168, 1, 1].into()), 4))
    }
    const NEAR: Option<Via> = Some(Via::Out(None, 4));

    #[test]
    fn splits() {
        assert_eq!(halves(&p("0.0.0.0/0")).unwrap(), [p("0.0.0.0/1"), p("128.0.0.0/1")]);
        assert_eq!(halves(&p("10.0.0.6/31")).unwrap(), [p("10.0.0.6/32"), p("10.0.0.7/32")]);
        assert_eq!(halves(&p("2001:db8::/32")).unwrap(), [p("2001:db8::/33"), p("2001:db8:8000::/33")]);
        assert_eq!((halves(&p("10.0.0.6")), halves(&p("::1"))), (None, None));
    }
    #[test]
    fn members_only() {
        let (h, x) = (home(), plan(&conf(), &home()));
        assert_eq!((go(&x, &h, "100.64.200.1", true), go(&x, &h, "1.1.1.1", true), go(&x, &h, "192.168.1.9", true)), (TUN, out(), NEAR));
        // 崩溃之后，去往成员的流量不会明文发到本地网络上
        assert_eq!((go(&x, &h, "100.64.200.1", false), go(&x, &h, "1.1.1.1", false)), (SHUT, out()));
        assert_eq!(go(&x, &h, "100.64.0.2", true), Some(Via::Here));
        assert_eq!(plan(&NetConf::default(), &h), Plan::default());
    }
    #[test]
    fn whole_exit() {
        let h = home();
        let exit = Some(Exit { v4: true, v6: false, lan: true, ..Default::default() });
        let x = plan(&NetConf { exit, ..conf() }, &h);
        assert_eq!((go(&x, &h, "1.1.1.1", true), go(&x, &h, "200.1.1.1", true), go(&x, &h, "192.168.1.9", true)), (TUN, TUN, NEAR));
        assert_eq!((go(&x, &h, "1.1.1.1", false), go(&x, &h, "200.1.1.1", false)), (SHUT, SHUT));
        // 出口没有 IPv6，也不能从本地漏出去
        assert_eq!((go(&x, &h, "2606:4700::1", true), go(&x, &h, "64:ff9b::101:101", true)), (SHUT, SHUT));
        // 绑定了物理网卡的承载靠全零地址找到原来的默认路由，它不能被盖住
        assert!(!x.routes.keys().any(|r| r.contains([0; 4].into()) || r.contains([0u16; 8].into())));
        // 允许回落时，崩溃后走原来的网络
        let x = plan(&NetConf { exit, fallback: true, ..conf() }, &h);
        assert_eq!((go(&x, &h, "1.1.1.1", true), go(&x, &h, "1.1.1.1", false), go(&x, &h, "2606:4700::1", true)), (TUN, out(), None));
        // 没有加入网络，或者出口不在线：断网
        let x = plan(&NetConf { exit: Some(Exit { lan: true, ..Default::default() }), ..Default::default() }, &h);
        assert_eq!((go(&x, &h, "1.1.1.1", true), go(&x, &h, "192.168.1.9", true)), (SHUT, NEAR));
    }
    /// 恶意的 DHCP 服务器推送公网网段的路由，不能把流量引出隧道。
    #[test]
    fn routes_pushed_by_the_local_network() {
        let mut h = home();
        h.extend([entry("8.0.0.0/8", "192.168.1.66", 4), entry("0.0.0.0/1", "192.168.1.66", 4), entry("9.9.9.0/24", "", 4)]);
        let exit = Some(Exit { v4: true, lan: true, ..Default::default() });
        let x = plan(&NetConf { exit, direct: vec![p("9.9.9.0/24")], ..conf() }, &h);
        assert_eq!((go(&x, &h, "8.8.8.8", true), go(&x, &h, "1.1.1.1", true)), (TUN, TUN));
        assert_eq!(go(&x, &h, "9.9.9.9", true), NEAR); // 用户自己指定直连的
        let half = plan(&NetConf { exits: vec![p("0.0.0.0/1")], ..conf() }, &h);
        assert_eq!((go(&half, &h, "1.1.1.1", true), go(&half, &h, "0.0.0.0", true)), (TUN, Some(Via::Out(Some([192, 168, 1, 66].into()), 4))));
        // 单个地址的要换下来；路由器自己的不动
        h.extend([entry("8.8.4.4", "192.168.1.66", 4), entry("198.51.100.1", "", 4)]);
        let x = plan(&NetConf { exit, ..conf() }, &h);
        assert_eq!((x.routes.get(&p("8.8.4.4")), x.routes.get(&p("198.51.100.1"))), (Some(&Via::Tun(None)), None));
        let mut h = home();
        h.push(entry("10.7.7.0/24", "192.168.1.66", 4));
        let x = plan(&NetConf { routes: vec![p("100.64.0.0/16"), p("10.7.0.0/16")], ..conf() }, &h);
        assert_eq!((go(&x, &h, "10.7.7.7", true), go(&x, &h, "10.7.8.8", true)), (TUN, TUN));
        // 网络自己的地址段也一样，哪怕是直连的
        h.push(entry("100.64.3.0/24", "", 4));
        assert_eq!(go(&plan(&conf(), &h), &h, "100.64.3.3", true), TUN);
    }
    #[test]
    fn chosen_lans_yield_to_connected_ones() {
        let mut h = home();
        h.push(entry("10.1.2.0/24", "", 7));
        let c = NetConf { routes: vec![p("100.64.0.0/16"), p("192.168.1.0/24"), p("10.1.0.0/16")], ..conf() };
        let x = plan(&c, &h);
        assert_eq!((go(&x, &h, "192.168.1.9", true), go(&x, &h, "10.1.2.9", true), go(&x, &h, "10.1.3.9", true)), (NEAR, Some(Via::Out(None, 7)), TUN));
        // 不许直连时，选用的内网优先
        let x = plan(&NetConf { exit: Some(Exit { v4: true, ..Default::default() }), ..c }, &h);
        assert_eq!((go(&x, &h, "10.1.2.9", true), go(&x, &h, "192.168.1.9", true)), (TUN, TUN));
    }
    #[test]
    fn table_of_exits() {
        let h = home();
        let c = NetConf { exits: vec![p("203.0.113.0/24"), p("198.51.100.7")], direct: vec![p("203.0.113.64/26"), p("5.5.5.0/24")], ..conf() };
        let x = plan(&c, &h);
        let to = |x: &Plan, a, alive| go(x, &h, a, alive);
        assert_eq!((to(&x, "203.0.113.1", true), to(&x, "203.0.113.65", true), to(&x, "198.51.100.7", true)), (TUN, out(), TUN));
        assert_eq!((to(&x, "203.0.113.1", false), to(&x, "1.1.1.1", true)), (SHUT, out()));
        assert!(!x.routes.contains_key(&p("5.5.5.0/24"))); // 本来就是直连，不必加
        // 有全局出口时才要加；没有地址可用的，不可达
        let x = plan(&NetConf { exit: Some(Exit { v4: true, ..Default::default() }), ..c.clone() }, &h);
        assert_eq!(to(&x, "5.5.5.5", true), out());
        assert_eq!(to(&plan(&NetConf { addrs: vec![], ..c.clone() }, &h), "203.0.113.1", true), SHUT);
        // 直连的与出口的相同时直连优先，占去半个互联网也一样
        let direct = vec![p("203.0.113.0/24"), p("0.0.0.0/1")];
        let x = plan(&NetConf { exit: Some(Exit { v4: true, ..Default::default() }), direct, ..c }, &h);
        assert_eq!((to(&x, "203.0.113.1", true), to(&x, "1.1.1.1", true), to(&x, "200.1.1.1", true)), (out(), out(), TUN));
    }
    /// 本机替别人转发的网段，不能被自己选的出口带走。
    #[test]
    fn forwarded_networks_stay() {
        let mut h = home();
        h.extend([entry("11.22.0.0/16", "192.168.1.3", 4), entry("10.9.0.0/16", "", 7)]);
        let forward = ["11.22.33.0/24", "44.0.0.0/8", "10.9.1.0/24", "0.0.0.0/0"].map(|s| Forward { to: p(s), masquerade: true }).to_vec();
        let x = plan(&NetConf { exit: Some(Exit { v4: true, lan: true, ..Default::default() }), forward, ..conf() }, &h);
        assert_eq!((go(&x, &h, "44.1.1.1", true), go(&x, &h, "1.1.1.1", true), go(&x, &h, "10.9.1.1", true)), (out(), TUN, Some(Via::Out(None, 7))));
        // 比默认路由具体的那条被盖住了，仍要照它走
        assert_eq!((go(&x, &h, "11.22.33.1", true), go(&x, &h, "11.22.44.1", true)), (Some(Via::Out(Some([192, 168, 1, 3].into()), 4)), TUN));
    }
    #[test]
    fn borrowed_address() {
        let ip: IpAddr = "203.0.113.10".parse().unwrap();
        let exit = Some(Exit { v4: true, lan: true, from: [Some(ip), None], ..Default::default() });
        let x = plan(&NetConf { exit, borrow: vec![ip], ..conf() }, &home());
        assert_eq!(go(&x, &home(), "1.1.1.1", true), Some(Via::Tun(Some(ip))));
        assert_eq!(go(&x, &home(), "100.64.0.9", true), Some(Via::Tun(Some("100.64.0.2".parse().unwrap()))));
        assert_eq!(x.bound.iter().collect::<Vec<_>>(), [&p("0.0.0.0/0")]);
    }
}
