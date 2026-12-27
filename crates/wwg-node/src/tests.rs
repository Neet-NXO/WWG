//! 不需要联网的检查。组网、换路、换钥等由 tests/net/test_mesh.py 在网络命名空间里跑真实的程序来检查。
use crate::guard::{Access, Guard};
use crate::test::Allowance;
use std::net::IpAddr;
use wwg_base::Prefix;
use wwg_control::Lpm;

fn net(s: &str) -> Prefix {
    s.parse().unwrap()
}
fn v4(src: &str, dst: &str) -> Vec<u8> {
    let mut p = vec![0x45; 28];
    for (at, a) in [(12, src), (16, dst)] {
        let IpAddr::V4(a) = a.parse().unwrap() else { panic!("要 IPv4") };
        p[at..at + 4].copy_from_slice(&a.octets());
    }
    p
}
fn v6(src: &str, dst: &str) -> Vec<u8> {
    let mut p = vec![0x60; 48];
    for (at, a) in [(8, src), (24, dst)] {
        let IpAddr::V6(a) = a.parse().unwrap() else { panic!("要 IPv6") };
        p[at..at + 16].copy_from_slice(&a.octets());
    }
    p
}

/// 成员 1 是普通成员，成员 2 是本机正在使用的出口，成员 3 发布了 192.168.7.0/24。
fn table() -> Lpm<u32> {
    let list = [("100.64.0.1/32", 1u32), ("fd77::1/128", 1), ("100.64.0.2/32", 2), ("0.0.0.0/0", 2), ("::/0", 2), ("100.64.0.3/32", 3), ("192.168.7.0/24", 3)];
    Lpm::new(list.map(|(p, v)| (net(p), v)).to_vec())
}

#[test]
fn members_reach_only_what_is_allowed() {
    let lpm = table();
    let mut access = Access {
        own: vec!["100.64.0.9".parse().unwrap(), "fd77::9".parse().unwrap()],
        local: vec![net("192.168.1.0/24"), net("203.0.114.0/24")],
        ..Default::default()
    };
    let own = [net("100.64.0.1/32"), net("fd77::1/128")];
    let ask = |a: &Access, p: &[u8]| {
        let mut g = Guard::default();
        // 连续两次的结果要相同：第二次走的是记住的地址。
        let r = g.check(0.0, p, true, 1, &lpm, &own, a);
        assert_eq!(r, g.check(0.0, p, true, 1, &lpm, &own, a));
        r
    };
    assert!(ask(&access, &v4("100.64.0.1", "100.64.0.9")));
    assert!(ask(&access, &v6("fd77::1", "fd77::9")));
    // 冒充别的成员、冒充公网地址。
    assert!(!ask(&access, &v4("100.64.0.3", "100.64.0.9")));
    assert!(!ask(&access, &v4("8.8.8.8", "100.64.0.9")));
    // 本机没有当出口，也没有发布网段。
    for dst in ["8.8.8.8", "192.168.1.5", "127.0.0.1", "100.64.0.2"] {
        assert!(!ask(&access, &v4("100.64.0.1", dst)), "{dst}");
    }
    // 只当 IPv4 出口：公网可以，内网、本机、组播、运营商内部地址都不行。
    access.exit = [true, false];
    assert!(ask(&access, &v4("100.64.0.1", "8.8.8.8")));
    for dst in ["192.168.1.5", "10.0.0.1", "127.0.0.1", "169.254.169.254", "224.0.0.251", "255.255.255.255", "100.64.0.2", "0.0.0.0", "203.0.114.7"] {
        assert!(!ask(&access, &v4("100.64.0.1", dst)), "{dst}");
    }
    assert!(!ask(&access, &v6("fd77::1", "2606:4700::1111")));
    // 发布了一个网段：只多出这个网段。
    access.nets = vec![net("192.168.1.0/28")];
    assert!(ask(&access, &v4("100.64.0.1", "192.168.1.5")));
    assert!(!ask(&access, &v4("100.64.0.1", "192.168.1.55")));
}

#[test]
fn exit_may_answer_for_the_internet_but_not_for_members() {
    let lpm = table();
    let access = Access { own: vec!["100.64.0.9".parse().unwrap()], local: vec![net("192.168.1.0/24")], ..Default::default() };
    let own = [net("100.64.0.2/32")];
    let mut g = Guard::default();
    let mut ask = |src: &str| g.check(0.0, &v4(src, "100.64.0.9"), true, 2, &lpm, &own, &access);
    assert!(ask("8.8.8.8") && ask("10.1.2.3") && ask("100.64.0.2"));
    // 别的成员的地址、别人发布的网段、本机自己的局域网和本机地址，出口都不能冒用。
    for src in ["100.64.0.1", "100.64.0.3", "192.168.7.7", "192.168.1.1", "127.0.0.1", "169.254.1.1", "224.0.0.1"] {
        assert!(!ask(src), "{src}");
    }
}

/// 出借者放行借用者以那个地址去整个公网，借用者收下出借者转来的一切公网来客；两边都不能借此冒充成员或进内网。
#[test]
fn borrowed_addresses_open_the_internet_only() {
    let ip = |s: &str| s.parse::<IpAddr>().unwrap();
    let ask = |a: &Access, lpm: &Lpm<u32>, peer: u32, nets: &[Prefix], src: &str, dst: &str| {
        let p = if src.contains(':') { v6(src, dst) } else { v4(src, dst) };
        let mut g = Guard::default();
        let r = g.check(0.0, &p, true, peer, lpm, nets, a);
        assert_eq!(r, g.check(0.0, &p, true, peer, lpm, nets, a));
        r
    };
    // 出借者：203.0.114.7 借给了成员 1，成员 3 没有借。
    let host = |s: &str| Prefix::host(ip(s));
    let lpm = Lpm::new(vec![(host("100.64.0.1"), 1u32), (host("203.0.114.7"), 1), (host("2600::7"), 1), (host("100.64.0.3"), 3)]);
    let mut lender = Access { own: vec![ip("100.64.0.9")], local: vec![net("203.0.114.0/24"), net("192.168.1.0/24")], ..Default::default() };
    let own = [host("100.64.0.1"), host("203.0.114.7"), host("2600::7")];
    assert!(!ask(&lender, &lpm, 1, &own, "203.0.114.7", "8.8.8.8"), "没有登记就不行");
    lender.lent = vec![(ip("203.0.114.7"), 1), (ip("2600::7"), 1)];
    for dst in ["8.8.8.8", "203.0.114.1", "100.64.0.9"] {
        assert!(ask(&lender, &lpm, 1, &own, "203.0.114.7", dst), "{dst}");
    }
    assert!(ask(&lender, &lpm, 1, &own, "2600::7", "2606:4700::1111"));
    for dst in ["192.168.1.5", "10.0.0.1", "127.0.0.1", "224.0.0.251", "100.64.0.3"] {
        assert!(!ask(&lender, &lpm, 1, &own, "203.0.114.7", dst), "{dst}");
    }
    assert!(!ask(&lender, &lpm, 1, &own, "100.64.0.1", "8.8.8.8"), "只借地址，不等于能用它当出口");
    assert!(!ask(&lender, &lpm, 1, &own, "203.0.114.8", "8.8.8.8"), "没有借的地址");
    assert!(!ask(&lender, &lpm, 3, &[host("100.64.0.3")], "203.0.114.7", "8.8.8.8"), "别的成员");

    // 借用者：没有用全局出口，查不到公网地址归谁。
    let lpm = Lpm::new(vec![(host("100.64.0.2"), 2u32), (host("100.64.0.3"), 3), (net("192.168.7.0/24"), 3)]);
    let a = Access { own: vec![ip("100.64.0.1")], local: vec![net("192.168.1.0/24")], loans: vec![(ip("203.0.114.7"), 2)], ..Default::default() };
    let own = [host("100.64.0.2")];
    for src in ["8.8.8.8", "203.0.114.1", "100.64.0.2", "10.9.9.9"] {
        assert!(ask(&a, &lpm, 2, &own, src, "203.0.114.7"), "{src}");
    }
    for src in ["100.64.0.3", "192.168.7.7", "192.168.1.1", "127.0.0.1"] {
        assert!(!ask(&a, &lpm, 2, &own, src, "203.0.114.7"), "{src}");
    }
    assert!(!ask(&a, &lpm, 2, &own, "8.8.8.8", "100.64.0.1"), "只能送到借来的地址");
    assert!(!ask(&a, &lpm, 3, &[host("100.64.0.3")], "8.8.8.8", "203.0.114.7"), "不是出借者送来的");
    assert!(ask(&a, &lpm, 3, &[host("100.64.0.3")], "100.64.0.3", "203.0.114.7"), "成员可以直接来找");
    // 往外发时：去公网和没有别的去处的交给出借者，去成员和选用的内网的不变。
    let via = |src: &str, dst: &str| a.lender(&v4(src, dst), &lpm);
    assert_eq!([via("203.0.114.7", "8.8.8.8"), via("203.0.114.7", "10.1.1.1")], [Some(2); 2]);
    assert_eq!([via("203.0.114.7", "192.168.7.7"), via("203.0.114.7", "224.0.0.1"), via("100.64.0.1", "8.8.8.8")], [None; 3]);
}

/// 只让一部分网段走某个出口时，它转来的差错报文出自途中的路由器，来源不在这些网段里，也要收下。
#[test]
fn errors_about_our_own_packets_get_through() {
    let list = [("100.64.0.2/32", 2u32), ("203.0.113.0/24", 2), ("100.64.0.3/32", 3), ("0.0.0.0/0", 3)];
    let lpm = Lpm::new(list.map(|(p, v)| (net(p), v)).to_vec());
    let access = Access { own: vec!["100.64.0.9".parse().unwrap()], local: vec![net("192.168.1.0/24")], ..Default::default() };
    let own = [net("100.64.0.2/32")];
    let error = |src: &str, dst: &str, kind: u8, about: &str| {
        let mut p = [v4(src, dst), v4("100.64.0.9", about)].concat();
        p[2..4].copy_from_slice(&56u16.to_be_bytes());
        p[6..8].fill(0);
        (p[9], p[20]) = (1, kind);
        p
    };
    let mut g = Guard::default();
    let mut ask = |p: &[u8]| g.check(0.0, p, true, 2, &lpm, &own, &access);
    assert!(ask(&error("198.51.100.1", "100.64.0.9", 3, "203.0.113.5")));
    assert!(ask(&error("10.0.0.1", "100.64.0.9", 11, "203.0.113.5")));
    // 说的是别人负责的包、不是差错报文、发给别人的、冒充本地局域网的；放行过的来源也不能再发别的。
    for p in [
        error("198.51.100.1", "100.64.0.9", 3, "8.8.8.8"),
        error("198.51.100.1", "100.64.0.9", 0, "203.0.113.5"),
        error("198.51.100.1", "100.64.0.8", 3, "203.0.113.5"),
        error("192.168.1.1", "100.64.0.9", 3, "203.0.113.5"),
        v4("198.51.100.1", "100.64.0.9"),
    ] {
        assert!(!ask(&p));
    }
}

#[test]
fn exit_table_rules() {
    let check = |list: &[(&str, &str)]| {
        let mut p = crate::files::Prefs::default();
        list.iter().for_each(|(via, n)| p.exit_table.entry(via.to_string()).or_default().push(net(n)));
        p.check()
    };
    assert!(check(&[("a", "203.0.113.0/24"), ("b", "203.0.113.0/25"), ("direct", "192.168.0.0/16"), ("a", "128.0.0.0/1")]).is_ok());
    for bad in [&[("a", "0.0.0.0/0")][..], &[("direct", "::/0")], &[("a", "192.168.1.0/24")], &[("a", "fd00::/8")], &[("a", "8.8.8.0/24"), ("b", "8.8.8.0/24")]]
    {
        assert!(check(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn guard_forgets_after_reset_and_survives_garbage() {
    let lpm = table();
    let mut access = Access { exit: [true, true], ..Default::default() };
    let own = [net("100.64.0.1/32")];
    let mut g = Guard::default();
    let p = v4("100.64.0.1", "8.8.8.8");
    assert!(g.check(0.0, &p, true, 1, &lpm, &own, &access));
    access.exit = [false, false];
    g.reset(None);
    assert!(!g.check(0.0, &p, true, 1, &lpm, &own, &access));
    // 转给网桥另一侧的帧只核对来源，而且不留下记忆。
    assert!(g.check(0.0, &p, false, 1, &lpm, &own, &access));
    assert!(!g.check(0.0, &p, true, 1, &lpm, &own, &access));
    for n in 0..p.len() {
        g.check(0.0, &p[..n], true, 1, &lpm, &own, &access);
        g.check(0.0, &v6("fd77::1", "fd77::9")[..n], true, 1, &lpm, &own, &access);
    }
    assert!(!g.check(0.0, &[], true, 1, &lpm, &own, &access) && !g.check(0.0, &[0xff; 60], true, 1, &lpm, &own, &access));
}

#[test]
fn load_requests_are_limited() {
    let mut a = Allowance::default();
    let mut t = 1000.0;
    let mut got = 0.0;
    // 一小时里不停地要，每次 60 秒。
    while t < 4600.0 {
        got += a.take(t, 60.0);
        t += 1.0;
    }
    assert!((2000.0..2200.0).contains(&got), "{got}");
    // 歇一阵之后又可以用满。
    assert_eq!(a.take(t + 1200.0, 60.0), 60.0);
}

/// 控制台的策略。
mod policy {
    use super::net;
    use crate::guard::{Access, Filter, Guard, Scope};
    use std::net::IpAddr;
    use std::sync::Arc;
    use wwg_base::Prefix;
    use wwg_control::Lpm;
    use wwg_control::view::{Proto, Rule, Target, View, Who};
    use wwg_crypto::NodeId;

    const ME: &str = "100.64.0.9";
    const PEER: &str = "100.64.0.1";
    const SYN: u8 = 2;
    const ACK: u8 = 16;
    const FIN: u8 = 17;

    fn id(n: u8) -> NodeId {
        NodeId([n; 32])
    }
    fn rule(to: Target, proto: Proto, ports: &[(u16, u16)], deny: bool) -> Rule {
        Rule { from: Who::Only(vec![id(1)]), to, proto, ports: ports.to_vec(), deny }
    }
    /// 编号为 1 的成员眼中的本机。时刻由测试推动。
    struct World {
        g: Guard,
        access: Access,
        lpm: Lpm<u32>,
        now: f64,
    }
    impl World {
        fn new(rules: Vec<Rule>) -> World {
            let ip = |s: &str| s.parse::<IpAddr>().unwrap();
            let access = Access { own: vec![ip(ME), ip("fd77::9")], local: vec![net("192.168.1.0/24")], ..Default::default() };
            let lpm = Lpm::new(vec![(net("100.64.0.1/32"), 1u32), (net("fd77::1/128"), 1), (net("0.0.0.0/0"), 1), (net("::/0"), 1), (net("100.64.0.2/32"), 2)]);
            let mut w = World { g: Guard::default(), access, lpm, now: 1000.0 };
            w.set(rules);
            w
        }
        fn set(&mut self, rules: Vec<Rule>) {
            self.g.reset(Some(Filter::new(&View { rules, ..View::closed() }).of(&id(1))));
        }
        fn at(&mut self, p: &[u8], here: bool) -> bool {
            let nets: [Prefix; 2] = [net("100.64.0.1/32"), net("fd77::1/128")];
            self.now += 0.01;
            let r = self.g.check(self.now, p, here, 1, &self.lpm, &nets, &self.access);
            assert_eq!(r, self.g.check(self.now, p, here, 1, &self.lpm, &nets, &self.access), "同一个包再来一次");
            r
        }
        fn from(&mut self, p: &[u8]) -> bool {
            self.at(p, true)
        }
        fn to(&mut self, p: &[u8]) {
            self.now += 0.01;
            self.g.sent(self.now, p, 1, &self.access);
        }
        fn tcp(&mut self, flags: u8, from: u16, to: u16) -> bool {
            self.from(&tcp(PEER, ME, flags, from, to))
        }
        fn reply(&mut self, flags: u8, from: u16, to: u16) {
            self.to(&tcp(ME, PEER, flags, from, to));
        }
    }
    fn packet(src: &str, dst: &str, proto: u8, body: &[u8]) -> Vec<u8> {
        let (src, dst): (IpAddr, IpAddr) = (src.parse().unwrap(), dst.parse().unwrap());
        let mut p = match (src, dst) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                let n = (20 + body.len() as u16).to_be_bytes();
                [&[0x45, 0, n[0], n[1], 0, 0, 0, 0, 64, proto, 0, 0][..], &a.octets(), &b.octets()].concat()
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                let n = (body.len() as u16).to_be_bytes();
                [&[0x60, 0, 0, 0, n[0], n[1], proto, 64][..], &a.octets(), &b.octets()].concat()
            }
            _ => panic!("地址族不同"),
        };
        p.extend(body);
        p
    }
    fn ports(from: u16, to: u16) -> Vec<u8> {
        [from.to_be_bytes(), to.to_be_bytes()].concat()
    }
    fn tcp(src: &str, dst: &str, flags: u8, from: u16, to: u16) -> Vec<u8> {
        packet(src, dst, 6, &[&ports(from, to)[..], &[0, 0, 0, 1, 0, 0, 0, 1, 0x50, flags, 1, 0, 0, 0, 0, 0]].concat())
    }
    fn udp(src: &str, dst: &str, from: u16, to: u16) -> Vec<u8> {
        packet(src, dst, 17, &[&ports(from, to)[..], &[0, 12, 0, 0, 1, 2, 3, 4]].concat())
    }
    fn icmp(src: &str, dst: &str, kind: u8, id: u16) -> Vec<u8> {
        let proto = if src.contains(':') { 58 } else { 1 };
        packet(src, dst, proto, &[&[kind, 0, 0, 0][..], &id.to_be_bytes(), &[0, 1, 9, 9]].concat())
    }
    /// 把一个包改成分片：offset 以 8 字节计。
    fn part(mut p: Vec<u8>, id: u16, offset: u16, more: bool) -> Vec<u8> {
        p[4..6].copy_from_slice(&id.to_be_bytes());
        p[6..8].copy_from_slice(&(offset | (more as u16) << 13).to_be_bytes());
        p
    }

    #[test]
    fn rules_name_protocols_and_ports() {
        let mut w = World::new(vec![
            rule(Target::Me, Proto::Tcp, &[(22, 22), (8000, 8010)], false),
            rule(Target::Me, Proto::Udp, &[], false),
            rule(Target::Me, Proto::Udp, &[(53, 53)], true),
        ]);
        assert!(w.tcp(SYN, 40_000, 22) && w.tcp(SYN, 40_001, 8000) && w.tcp(SYN, 40_002, 8010) && w.tcp(ACK, 40_002, 8010));
        assert!(!w.tcp(SYN, 40_000, 23) && !w.tcp(SYN, 40_000, 7999) && !w.tcp(SYN, 40_000, 8011) && !w.tcp(ACK, 22, 23));
        assert!(w.from(&udp(PEER, ME, 5, 5000)) && !w.from(&udp(PEER, ME, 5, 53)), "拒绝的先于允许的");
        assert!(!w.from(&icmp(PEER, ME, 8, 7)) && !w.from(&packet(PEER, ME, 47, &[0; 8])));
        assert!(w.from(&tcp("fd77::1", "fd77::9", SYN, 1, 22)) && !w.from(&tcp("fd77::1", "fd77::9", SYN, 1, 21)));
        // 别的地址照旧不行：不是它的来源，不归本机的目的
        assert!(!w.from(&tcp("100.64.0.2", ME, SYN, 1, 22)) && !w.from(&tcp(PEER, "192.168.1.5", SYN, 1, 22)));
        // 规则里没有它，就什么都不收；全放行的什么都收
        let f = &mut Filter::new(&View { rules: vec![rule(Target::Me, Proto::All, &[], false)], ..View::closed() });
        w.g.reset(Some(f.of(&id(2))));
        assert!(!w.tcp(SYN, 40_000, 22) && !w.tcp(ACK, 40_000, 22) && !w.from(&icmp(PEER, ME, 8, 7)));
        w.g.reset(Some(f.of(&id(1))));
        assert!(w.tcp(SYN, 40_000, 23) && w.from(&icmp(PEER, ME, 8, 7)) && w.from(&packet(PEER, ME, 47, &[0; 8])));
        w.g.reset(None);
        assert!(w.tcp(SYN, 40_000, 23));
    }

    /// 规则按域名写时，只有本机替它解析出来的地址才能去；解析什么也由规则说了算。
    #[test]
    fn rules_name_domains() {
        let to = |d: &[&str]| Target::Domains(d.iter().map(|x| x.to_string()).collect());
        let mut w = World::new(vec![
            rule(to(&["Bad.corp.example"]), Proto::All, &[], true),
            rule(to(&["*.corp.example", "git.example.org"]), Proto::Tcp, &[(443, 443)], false),
        ]);
        w.access.nets = vec![net("0.0.0.0/0")];
        w.access.dns = true;
        let web = |to: &str, port| tcp(PEER, to, SYN, 40_000, port);
        assert!(!w.from(&web("10.8.0.1", 443)), "还没有解析过");
        crate::far::serve(&mut w.access.names, 1.0, "www.corp.example", &["10.8.0.1".parse().unwrap(), ME.parse().unwrap()]);
        crate::far::serve(&mut w.access.names, 1.0, "bad.corp.example", &["10.8.0.2".parse().unwrap()]);
        crate::far::serve(&mut w.access.names, 1.0, "other.example", &["10.8.0.3".parse().unwrap()]);
        assert!(w.from(&web("10.8.0.1", 443)) && !w.from(&web("10.8.0.1", 80)) && !w.from(&web("10.8.0.9", 443)));
        assert!(!w.from(&web("10.8.0.2", 443)) && !w.from(&web("10.8.0.3", 443)) && !w.from(&web(ME, 443)), "拒绝的、不在规则里的、解析到本机的");
        // 一个地址有几个域名时，拒绝的先于允许的
        crate::far::serve(&mut w.access.names, 1.0, "bad.corp.example", &["10.8.0.1".parse().unwrap()]);
        assert!(!w.from(&tcp(PEER, "10.8.0.1", SYN, 40_001, 443)));
        // 只能用 UDP 来问，由本程序看问的是什么
        assert!(w.from(&udp(PEER, ME, 5, 53)) && !w.tcp(SYN, 5, 53) && !w.from(&udp(PEER, "10.8.0.1", 5, 53)));
        let may = |w: &World, list: [&str; 6]| list.map(|n| w.g.may_ask(n));
        let list = ["www.corp.example", "a.b.corp.example", "corp.example", "git.example.org", "bad.corp.example", "other.example"];
        assert_eq!(may(&w, list), [true, true, false, true, false, false]);
        w.set(vec![rule(Target::Internet, Proto::All, &[], false)]);
        assert_eq!(may(&w, list), [true; 6]);
        w.set(vec![rule(Target::Me, Proto::All, &[], false)]);
        assert_eq!(may(&w, list), [false; 6]);
        w.g.reset(None);
        assert_eq!(may(&w, list), [true; 6]);
    }

    #[test]
    fn replies_come_back() {
        let mut w = World::new(vec![]);
        // 本机发起的 TCP、UDP、ping，只放行恰好对得上的回程
        assert!(!w.tcp(ACK, 22, 40_000));
        w.reply(SYN, 40_000, 22);
        assert!(w.tcp(SYN | ACK, 22, 40_000) && w.tcp(ACK, 22, 40_000));
        assert!(!w.tcp(ACK, 22, 40_001) && !w.tcp(ACK, 23, 40_000) && !w.from(&udp(PEER, ME, 22, 40_000)));
        assert!(!w.tcp(SYN, 22, 40_000), "不能借这条连接反过来发起");
        w.to(&udp(ME, PEER, 5000, 53));
        assert!(w.from(&udp(PEER, ME, 53, 5000)) && !w.from(&udp(PEER, ME, 54, 5000)));
        w.to(&icmp(ME, PEER, 8, 7));
        assert!(w.from(&icmp(PEER, ME, 0, 7)) && !w.from(&icmp(PEER, ME, 0, 8)) && !w.from(&icmp(PEER, ME, 8, 7)));
        w.to(&icmp("fd77::9", "fd77::1", 128, 7));
        assert!(w.from(&icmp("fd77::1", "fd77::9", 129, 7)) && !w.from(&icmp("fd77::1", "fd77::9", 128, 7)));
        // 应答对方的 ping，不等于本机发起
        w.to(&icmp(ME, PEER, 0, 9));
        assert!(!w.from(&icmp(PEER, ME, 8, 9)));
        // 经它上网也一样
        w.to(&tcp(ME, "8.8.8.8", SYN, 40_009, 443));
        assert!(w.from(&tcp("8.8.8.8", ME, ACK, 443, 40_009)) && !w.from(&tcp("8.8.4.4", ME, ACK, 443, 40_009)));
    }

    /// 权限收回后，正在进行的连接立即中断，本机还在往外发也不会让它恢复；又允许了就接着通。
    #[test]
    fn changes_apply_to_open_connections() {
        let ssh = || vec![rule(Target::Me, Proto::Tcp, &[(22, 22)], false)];
        let mut w = World::new(ssh());
        assert!(w.tcp(SYN, 40_000, 22));
        w.reply(SYN | ACK, 22, 40_000);
        w.reply(SYN, 40_100, 443);
        assert!(w.tcp(ACK, 40_000, 22) && w.tcp(ACK, 443, 40_100));
        w.set(vec![]);
        assert!(!w.tcp(ACK, 40_000, 22));
        w.reply(ACK, 22, 40_000);
        assert!(!w.tcp(ACK, 40_000, 22) && !w.tcp(SYN, 40_000, 22));
        assert!(w.tcp(ACK, 443, 40_100), "本机发起的不受影响");
        // 本机的程序一直在重发，过多久也一样
        for _ in 0..50 {
            w.now += 100.0;
            w.reply(ACK, 22, 40_000);
        }
        assert!(!w.tcp(ACK, 40_000, 22));
        w.set(ssh());
        assert!(w.tcp(ACK, 40_000, 22));
        // 原来全通，不必记录；改成有限制之后，分得清是谁发起的
        let mut w = World::new(vec![rule(Target::Me, Proto::All, &[], false)]);
        assert!(w.tcp(SYN, 40_000, 22));
        w.reply(ACK, 22, 40_000);
        w.reply(ACK, 40_100, 443);
        w.set(vec![]);
        w.reply(ACK, 22, 40_000);
        w.reply(ACK, 40_100, 443);
        assert!(!w.tcp(ACK, 40_000, 22) && w.tcp(ACK, 443, 40_100));
    }

    #[test]
    fn connections_end() {
        let mut w = World::new(vec![]);
        w.reply(SYN, 40_000, 22);
        w.now += 119.0;
        assert!(w.tcp(ACK, 22, 40_000));
        w.now += 80_000.0;
        assert!(w.tcp(ACK, 22, 40_000), "连上之后可以闲很久");
        assert!(w.tcp(FIN, 22, 40_000));
        w.now += 119.0;
        assert!(w.tcp(ACK, 22, 40_000));
        w.now += 121.0;
        assert!(!w.tcp(ACK, 22, 40_000), "关闭之后只再留两分钟");
        w.to(&udp(ME, PEER, 5000, 53));
        w.now += 181.0;
        assert!(!w.from(&udp(PEER, ME, 53, 5000)));
        // 对方开再多连接，也挤不掉本机的；记录有上限
        w.set(vec![rule(Target::Me, Proto::Udp, &[(9, 9)], false)]);
        w.reply(SYN, 40_000, 22);
        assert!(w.tcp(ACK, 22, 40_000));
        for i in 0..40_000u32 {
            w.now += 0.001;
            assert!(w.from(&packet(PEER, ME, 17, &[&ports(i as u16, 9)[..], &[0, 8, 0, 0]].concat())));
        }
        assert!(w.tcp(ACK, 22, 40_000) && w.g.count() <= 16_384, "{}", w.g.count());
        w.now += 200.0;
        w.g.tidy(w.now);
        assert_eq!(w.g.count(), 1);
    }

    #[test]
    fn errors_and_fragments() {
        let mut w = World::new(vec![rule(Target::Me, Proto::Udp, &[(9, 9)], false)]);
        let error = |src: &str, about: &[u8]| packet(src, ME, 1, &[&[3, 4, 0, 0, 0, 0, 5, 0][..], &about[..28]].concat());
        let mine = tcp(ME, "8.8.8.8", SYN, 40_000, 443);
        assert!(!w.from(&error(PEER, &mine)));
        w.to(&mine);
        assert!(w.from(&error(PEER, &mine)) && w.from(&error("8.8.8.8", &mine)));
        assert!(!w.from(&error(PEER, &tcp(ME, "8.8.8.8", SYN, 40_001, 443))));
        // 第一片核对端口，后面的跟着它走
        let whole = |port| udp(PEER, ME, 5, port);
        let rest = |id| part(packet(PEER, ME, 17, &[7; 16]), id, 100, false);
        assert!(!w.from(&rest(1)) && w.from(&part(whole(9), 1, 0, true)) && w.from(&rest(1)) && !w.from(&rest(2)));
        assert!(!w.from(&part(whole(8), 2, 0, true)) && !w.from(&rest(2)));
        assert!(!w.from(&part(packet(PEER, ME, 6, &[7; 16]), 1, 1, false)), "用来改写 TCP 标志的分片");
        w.set(vec![]);
        assert!(!w.from(&rest(1)));
        // 残缺的包
        let p = tcp(PEER, ME, SYN, 1, 9);
        (0..p.len()).for_each(|n| assert!(!w.from(&p[..n])));
        for n in 0..12 {
            assert!(!w.from(&packet(PEER, ME, 6, &p[20..20 + n])) && !w.from(&packet(PEER, ME, 1, &[3; 12][..n])));
            w.to(&packet(ME, PEER, 6, &p[20..20 + n]));
        }
    }

    /// 经本机去内网和公网，也按规则核对；能经本机上网的可以请它解析域名。
    #[test]
    fn places_behind_us() {
        let lan = || Target::Net(net("192.168.1.0/28"));
        let mut w = World::new(vec![rule(lan(), Proto::Tcp, &[(80, 80)], false)]);
        w.access.nets = vec![net("192.168.1.0/24")];
        let to = |dst: &str, port| tcp(PEER, dst, SYN, 40_000, port);
        assert!(w.from(&to("192.168.1.5", 80)) && !w.from(&to("192.168.1.5", 81)) && !w.from(&to("192.168.1.55", 80)));
        assert!(!w.from(&to(ME, 80)), "网段的规则不包括本机的隧道地址");
        w.access.exit = [true, false];
        assert!(!w.from(&to("8.8.8.8", 80)));
        let ask = udp(PEER, ME, 5, 53);
        (w.access.dns, w.access.nets) = (true, vec![]);
        w.set(vec![rule(lan(), Proto::All, &[], false)]);
        assert!(!w.from(&ask) && !w.from(&to("192.168.1.5", 80)), "没有在转发的网段");
        w.set(vec![rule(Target::Internet, Proto::All, &[], false)]);
        assert!(w.from(&to("8.8.8.8", 80)) && w.from(&ask) && !w.from(&udp(PEER, ME, 5, 54)) && !w.from(&to("192.168.1.5", 80)));
        w.access.dns = false;
        w.g.reset(None);
        w.set(vec![rule(Target::Internet, Proto::All, &[], false)]);
        assert!(!w.from(&ask), "53 端口上是别的服务");
    }

    /// 借用公网地址不受策略限制，两个方向都是。
    #[test]
    fn borrowed_addresses_are_exempt() {
        let public = "203.0.113.7";
        let mut w = World::new(vec![]);
        w.access.loans = vec![(public.parse().unwrap(), 1)];
        assert!(w.from(&tcp("8.8.8.8", public, SYN, 1, 22)) && !w.from(&tcp("8.8.8.8", ME, SYN, 1, 22)));
        w.to(&tcp(public, "8.8.8.8", SYN, 40_000, 22));
        assert_eq!(w.g.count(), 0);
        w.access.loans.clear();
        w.access.lent = vec![(public.parse().unwrap(), 1)];
        w.lpm = Lpm::new(vec![(net("100.64.0.1/32"), 1u32), (net("203.0.113.7/32"), 1)]);
        w.g.reset(None);
        w.set(vec![]);
        let nets = [net("203.0.113.7/32")];
        let mut ask = |dst: &str| w.g.check(0.0, &tcp(public, dst, SYN, 40_000, 443), true, 1, &w.lpm, &nets, &w.access);
        assert!(ask("8.8.8.8") && !ask(ME), "去本机仍按规则");
    }

    /// 二层模式：组播和桥接在后面的设备。
    #[test]
    fn frames_for_others() {
        let mut w = World::new(vec![rule(Target::Me, Proto::Udp, &[(5353, 5353)], false)]);
        assert!(w.at(&udp(PEER, "224.0.0.251", 5353, 5353), false) && !w.at(&udp(PEER, "224.0.0.251", 1, 1900), false));
        assert!(!w.at(&udp(PEER, "192.168.1.7", 1, 5353), false), "只能访问本机的一部分，就不能访问后面的设备");
        w.to(&udp("192.168.1.7", PEER, 40_000, 53));
        assert!(w.at(&udp(PEER, "192.168.1.7", 53, 40_000), false));
        w.set(vec![rule(Target::Me, Proto::All, &[], false)]);
        assert!(w.at(&udp(PEER, "192.168.1.7", 1, 5353), false));
    }

    /// 流量记录：谁发起的、起止、流量、拦下的次数。
    #[test]
    fn connections_are_logged() {
        use wwg_control::flow::Flow;
        let mut w = World::new(vec![rule(Target::Me, Proto::Tcp, &[(80, 80)], false), rule(Target::Me, Proto::Icmp, &[], false)]);
        w.access.exit = [true, false];
        let log = |sizes| Arc::new(Scope { sizes, nets: vec![net("198.51.100.0/24")] });
        w.g.log(Some(&log(true)));
        let mut lpm = Lpm::new(vec![]);
        let mut got = |w: &mut World, p: &[u8]| {
            std::mem::swap(&mut w.lpm, &mut lpm);
            let nets = [net("100.64.0.1/32")];
            w.now += 0.01;
            let ok = w.g.check(w.now, p, true, 1, &lpm, &nets, &w.access);
            std::mem::swap(&mut w.lpm, &mut lpm);
            ok
        };
        // 比真实时刻早 1000 秒的时钟：now 为 1000 时是 Unix 时间 2000 秒。
        let tell = |w: &mut World, room: usize| -> Vec<Flow> {
            let mut out = vec![];
            w.g.meter.as_mut().unwrap().collect(w.now, w.now + 1000.0, id(1), room, &mut out);
            out
        };
        // 对方发起的网页访问，另一个端口被拦下两次。
        let (syn, ack) = (tcp(PEER, ME, SYN, 40_000, 80), tcp(PEER, ME, ACK, 40_000, 80));
        assert!(got(&mut w, &syn));
        w.reply(SYN | ACK, 80, 40_000);
        assert!(got(&mut w, &ack) && got(&mut w, &ack));
        assert!(!got(&mut w, &tcp(PEER, ME, SYN, 40_001, 81)) && !got(&mut w, &tcp(PEER, ME, SYN, 40_001, 81)));
        // 冒充别的成员的不记。
        assert!(!got(&mut w, &tcp("100.64.0.2", ME, SYN, 1, 80)));
        // 本机发起的查询和 ping。
        w.to(&udp(ME, PEER, 50_000, 53));
        assert!(got(&mut w, &udp(PEER, ME, 53, 50_000)));
        w.to(&icmp(ME, PEER, 8, 7));
        assert!(got(&mut w, &icmp(PEER, ME, 0, 7)));
        // 经出口上网的不记，写明的公网网段才记。
        w.to(&tcp(ME, "8.8.8.8", SYN, 50_001, 443));
        w.to(&tcp(ME, "198.51.100.7", SYN, 50_002, 443));
        let (mut all, more) = (tell(&mut w, 3), tell(&mut w, 100));
        assert_eq!((all.len(), more.len()), (3, 2), "一次报不完的留到下次");
        all.extend(more);
        all.sort_by_key(|f| (f.proto, f.to.1));
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let ends = |f: &Flow| (f.ours, f.from, f.to, f.start, f.end, f.drops, f.rx, f.tx);
        let want = [
            (true, (ip(ME), 0), (ip(PEER), 0), true, false, 0, (1, 30), (1, 30)),
            (false, (ip(PEER), 40_000), (ip(ME), 80), true, false, 0, (3, 120), (1, 40)),
            (false, (ip(PEER), 40_001), (ip(ME), 81), true, false, 2, (2, 80), (0, 0)),
            (true, (ip(ME), 50_002), (ip("198.51.100.7"), 443), true, false, 0, (0, 0), (1, 40)),
            (true, (ip(ME), 50_000), (ip(PEER), 53), true, false, 0, (1, 32), (1, 32)),
        ];
        assert_eq!(all.iter().map(ends).collect::<Vec<_>>(), want);
        let web = &all[1];
        assert!(web.since.abs_diff(2_000_010) <= 1 && web.until.abs_diff(2_000_040) <= 1 && web.peer == id(1), "{web:?}");

        // 没有新的就不报；过五分钟报新增的一段；断开以后报结束，接着同样的端口又是新的一条。
        assert_eq!(tell(&mut w, 100), []);
        w.now += 301.0;
        assert!(got(&mut w, &ack));
        let next = tell(&mut w, 100);
        let find = |all: &[Flow], id: u64| all.iter().find(|f| f.id == id).cloned().unwrap();
        assert_eq!(next.len(), 5, "其余几条久没有动静，算结束了");
        assert!(next.iter().all(|f| f.id == web.id || f.end && !f.start && f.rx.0 + f.tx.0 == 0));
        let f = find(&next, web.id);
        assert_eq!((f.start, f.end, f.rx, f.tx, f.until - f.since), (false, false, (1, 40), (0, 0), 0));
        assert!(got(&mut w, &tcp(PEER, ME, FIN, 40_000, 80)));
        w.reply(FIN, 80, 40_000);
        assert_eq!(tell(&mut w, 100), []);
        w.now += 2.0;
        assert!(got(&mut w, &syn));
        let next = tell(&mut w, 100);
        assert_eq!(next.len(), 2);
        let f = find(&next, web.id);
        assert_eq!((f.start, f.end, f.rx, f.tx), (false, true, (1, 40), (1, 40)));
        assert!(next.iter().any(|f| f.id != web.id && f.start && !f.end));

        // 不统计大小；分片算进它的那一条；太多时只计个数；关掉就什么都不留。
        w.g.log(None);
        w.g.log(Some(&log(false)));
        assert!(got(&mut w, &ack) && w.g.meter.is_some());
        assert_eq!(tell(&mut w, 100).iter().map(|f| (f.rx, f.tx)).collect::<Vec<_>>(), [((0, 0), (0, 0))]);
        w.g.log(Some(&log(true)));
        let ping = icmp(PEER, ME, 8, 9);
        assert!(got(&mut w, &part(ping.clone(), 5, 0, true)) && got(&mut w, &part(ping, 5, 2, false)));
        assert_eq!(tell(&mut w, 100)[0].rx, (2, 60));
        w.set(vec![rule(Target::Me, Proto::All, &[], false)]);
        for n in 0..5000 {
            assert!(got(&mut w, &udp(PEER, ME, n, 9)));
        }
        let mut out = vec![];
        let lost = w.g.meter.as_mut().unwrap().collect(w.now, 0.0, id(1), 9999, &mut out);
        assert!(lost > 900 && out.len() as u64 + lost >= 5000, "{lost} {}", out.len());
        w.g.log(None);
        assert!(got(&mut w, &ack) && w.g.meter.is_none());
    }

    #[test]
    fn shared_between_equals() {
        let v = View {
            rules: vec![Rule { from: Who::AllBut(vec![id(3)]), ..rule(Target::Me, Proto::All, &[], false) }, rule(Target::Me, Proto::All, &[], true)],
            ..View::closed()
        };
        let mut f = Filter::new(&v);
        assert!(std::sync::Arc::ptr_eq(&f.of(&id(4)), &f.of(&id(5))) && !std::sync::Arc::ptr_eq(&f.of(&id(1)), &f.of(&id(5))));
        assert!(format!("{:?}", f.of(&id(3))).ends_with("Policy([])"));
    }
}

/// 两个核心走本机回环，用 TCP 相连。
mod streams {
    use crate::core::{Core, Note, Sock};
    use crate::dial::stream_key;
    use crate::test::{Halt, on_request};
    use std::net::SocketAddr;
    use std::sync::Arc;
    use wwg_base::{now, unix_ms};
    use wwg_carrier::{Kind, SockId};
    use wwg_control::{Carrier, Endpoint};
    use wwg_crypto::{Cipher, Identity, Key, NetworkId, NodeId};

    fn core(nok: &Key) -> Core {
        let id = Arc::new(Identity::generate());
        let mut c = Core::new(id, NetworkId([1; 16]), Cipher::Aes, Default::default(), Default::default()).unwrap();
        c.set_keys(vec![nok.clone()], vec![]);
        c.t.floor = unix_ms() - 60_000;
        c.access.local = vec![super::net("127.0.0.0/8")];
        c
    }
    fn knows(a: &mut Core, b: &Core) -> u32 {
        let p = a.t.insert(b.id.id(), "x", Cipher::Aes);
        let x = a.t.get_mut(p).unwrap();
        (x.kem_hash, x.kem) = (Some(wwg_crypto::hash(&[b.id.kem_public()])), Some(Box::new(*b.id.kem_public())));
        p
    }
    /// 轮流推进，直到条件成立。
    fn until(what: &str, a: &mut Core, b: &mut Core, secs: f64, mut done: impl FnMut(&Core, &Core) -> bool) {
        let end = now() + secs;
        while !done(a, b) {
            assert!(now() < end, "{what}：等不到");
            a.turn(now() + 0.002);
            b.turn(now() + 0.002);
        }
    }
    fn open(b: &mut Core, p: u32, nok: &Key, to: SocketAddr, whose: &NodeId) -> SockId {
        let s = b.net.connect(Kind::Tcp, to, &stream_key(nok, whose), "").unwrap();
        b.socks.insert(s, Sock { kind: Kind::Tcp, remote: Some(to), guest: false, owner: None, reflect: false });
        b.t.get_mut(p).unwrap().chan.as_mut().unwrap().streams.push(s);
        s
    }

    /// 只凭握手消息不能长期占着连接；每个对端也只能占几条。
    #[test]
    fn few_per_peer() {
        let nok = Key([7; 32]);
        let (mut a, mut b) = (core(&nok), core(&nok));
        let (pa, pb) = (knows(&mut a, &b), knows(&mut b, &a));
        let l = a.listen(Kind::Tcp, "127.0.0.1:0".parse().unwrap()).unwrap();
        let to = a.net.local(l).unwrap();
        let guests = |a: &Core| a.socks.values().filter(|s| s.guest).count();
        let owned = |a: &Core| a.socks.values().filter(|s| s.owner.is_some_and(|o| o.0 == pa)).count();
        b.set_ends(now(), pb, vec![Endpoint { carrier: Carrier::Tcp, addr: to }]);
        b.dial(now(), pb);
        // a 应答之后、b 的会话包到达之前，这条流仍是来客
        until("握手", &mut a, &mut b, 9.0, |a, _| a.t.get(pa).unwrap().guests.len() == 1);
        assert_eq!((guests(&a), owned(&a)), (1, 0));
        until("会话", &mut a, &mut b, 9.0, |a, b| a.t.get(pa).unwrap().chan.is_some() && b.t.get(pb).unwrap().chan.is_some());
        assert_eq!((guests(&a), owned(&a)), (0, 1));
        let me = a.id.id();
        let mut last = 0;
        for _ in 0..12 {
            last = open(&mut b, pb, &nok, to, &me);
            let from = b.net.local(last).unwrap();
            until("新的流", &mut a, &mut b, 9.0, |a, _| a.socks.values().any(|s| s.owner.is_some() && s.remote == Some(from)));
            assert!(owned(&a) <= 8, "{}", owned(&a));
        }
        assert_eq!(owned(&a), 8);
        assert!(b.socks.contains_key(&last) && a.t.get(pa).unwrap().chan.is_some());
        // 断开之后一条也不留
        a.drop_chan(pa);
        assert_eq!(owned(&a), 0);
        assert!(a.notes.iter().any(|n| matches!(n, Note::Down { peer } if *peer == pa)));
    }

    /// 休眠之后会话照旧，只是密钥该换就换；休眠解释不了的时间跳跃，说明可能有另一份同样的密钥，全部作废。
    #[test]
    fn asleep_or_copied() {
        let nok = Key([7; 32]);
        let (mut a, mut b) = (core(&nok), core(&nok));
        let (pa, pb) = (knows(&mut a, &b), knows(&mut b, &a));
        let l = a.listen(Kind::Tcp, "127.0.0.1:0".parse().unwrap()).unwrap();
        b.set_ends(now(), pb, vec![Endpoint { carrier: Carrier::Tcp, addr: a.net.local(l).unwrap() }]);
        b.dial(now(), pb);
        until("会话", &mut a, &mut b, 9.0, |a, b| a.t.get(pa).unwrap().chan.is_some() && b.t.get(pb).unwrap().chan.is_some());
        let boot = |c: &Core, p| c.t.get(p).unwrap().chan.as_ref().map(|c| c.boot);
        let old = boot(&b, pb);
        b.jumped(now(), 400.0, 399.5);
        b.send_message(pb, b"awake");
        until("醒来后的消息", &mut a, &mut b, 9.0, |a, _| a.notes.iter().any(|n| matches!(n, Note::Message { data, .. } if data == b"awake")));
        assert!(old.is_some() && boot(&b, pb) == old);
        // 睡过了保留会话的期限。先等对方的确认都到了：跳过之后才到的话，就算是刚有过往来
        let quiet = now() + 0.3;
        until("安静", &mut a, &mut b, 9.0, |_, _| now() > quiet);
        b.jumped(now(), 4000.0, 4000.0);
        until("忘掉", &mut a, &mut b, 9.0, |_, b| boot(b, pb).is_none());
        a.jumped(now(), 4000.0, 3000.0);
        assert!(boot(&a, pa).is_none());
    }

    /// 半路停下测速，而请对方停下的那个包丢了：还收到负载，就再请一次。
    #[test]
    fn stopped_even_if_lost() {
        let nok = Key([7; 32]);
        let (mut a, mut b) = (core(&nok), core(&nok));
        let (pa, pb) = (knows(&mut a, &b), knows(&mut b, &a));
        let l = a.listen(Kind::Tcp, "127.0.0.1:0".parse().unwrap()).unwrap();
        b.set_ends(now(), pb, vec![Endpoint { carrier: Carrier::Tcp, addr: a.net.local(l).unwrap() }]);
        b.dial(now(), pb);
        until("会话", &mut a, &mut b, 9.0, |a, b| a.t.get(pa).unwrap().chan.is_some() && b.t.get(pb).unwrap().chan.is_some());
        for halt in [Halt::default(), Halt::lost()] {
            let c = b.t.get_mut(pb).unwrap().chan.as_mut().unwrap();
            on_request(now(), c, 30.0, 2000);
            c.chores = now();
            b.touch(pb);
            let old = a.t.get(pa).unwrap().chan.as_ref().unwrap().load.bytes;
            until("负载", &mut a, &mut b, 9.0, |a, _| a.t.get(pa).unwrap().chan.as_ref().unwrap().load.bytes > old);
            let c = a.t.get_mut(pa).unwrap().chan.as_mut().unwrap();
            (c.halt, c.chores) = (Some(halt), now());
            a.touch(pa);
            until("停下", &mut a, &mut b, 9.0, |a, b| {
                a.t.get(pa).unwrap().chan.as_ref().unwrap().halt.is_none() && b.t.get(pb).unwrap().chan.as_ref().unwrap().serving.is_none()
            });
        }
    }

    /// 旧的 NOK 过期之后，用它建立的会话照常，但拿着它的人发起的握手不再得到应答。
    #[test]
    fn expired_key() {
        let (old, new) = (Key([7; 32]), Key([8; 32]));
        let (mut a, mut b) = (core(&old), core(&old));
        let (pa, pb) = (knows(&mut a, &b), knows(&mut b, &a));
        let l = a.listen(Kind::Tcp, "127.0.0.1:0".parse().unwrap()).unwrap();
        let ends = vec![Endpoint { carrier: Carrier::Tcp, addr: a.net.local(l).unwrap() }];
        b.set_ends(now(), pb, ends.clone());
        b.dial(now(), pb);
        until("会话", &mut a, &mut b, 9.0, |a, b| a.t.get(pa).unwrap().chan.is_some() && b.t.get(pb).unwrap().chan.is_some());
        // b 还没有换到新的上，仍用旧的盖包头
        b.set_keys(vec![old.clone(), new.clone()], vec![]);
        a.set_keys(vec![new], vec![]);
        // 会话里的消息两个方向都通
        b.send_message(pb, b"hello");
        a.send_message(pa, b"world");
        let got = |c: &Core, want: &[u8]| c.notes.iter().any(|n| matches!(n, Note::Message { data, .. } if data == want));
        until("消息", &mut a, &mut b, 9.0, |a, b| got(a, b"hello") && got(b, b"world"));
        // 被移出的成员：还拿着旧的 NOK，也在名单上，也得不到应答
        let mut c = core(&old);
        let (pc, _) = (knows(&mut c, &a), knows(&mut a, &c));
        let udp = a.open_udp("127.0.0.1:0".parse().unwrap()).unwrap();
        let at = a.net.local(udp).unwrap();
        c.main[0] = Some(c.open_udp("127.0.0.1:0".parse().unwrap()).unwrap());
        c.set_ends(now(), pc, vec![Endpoint { carrier: Carrier::Udp, addr: at }]);
        c.dial(now(), pc);
        let (stray, end) = (a.stray, now() + 1.5);
        until("时间到", &mut a, &mut c, 9.0, |_, _| now() > end);
        assert!(c.t.get(pc).unwrap().chan.is_none() && a.t.iter().all(|x| x.1.guests.is_empty()), "{}", a.stray - stray);
    }
}
