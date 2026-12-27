//! 把 [`NetConf`] 换算成手机系统的 VPN 服务能接受的样子。
//!
//! 手机上只有一张“哪些网段进隧道”的表，没有策略路由，也不能写“这一段除外”（安卓 13 起才有）。
//! 所以先按 Linux 上同样的先后规则判断每个地址走哪边，再拆成互不重叠的网段。
use crate::NetConf;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use wwg_base::{NOT_PUBLIC, Prefix};

/// 路由再多，系统的进程间通信就装不下了。
const MOST: usize = 8000;
/// 没有 IPv4 地址又要挡住 IPv4 时占位用的，留给这种用途的地址（RFC 7600）：系统不接受没有地址的网卡。
const NOBODY: Prefix = Prefix::v4([192, 0, 0, 8], 32);

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Plan {
    pub addrs: Vec<Prefix>,
    /// 进隧道的网段，互不重叠；其余的走原来的网络。
    pub routes: Vec<Prefix>,
    /// 为空时沿用原来的服务器。
    pub dns: Vec<IpAddr>,
    pub search: Vec<String>,
    pub mtu: u16,
    /// 没有列进 routes 的，IPv4、IPv6 各能不能走原来的网络。
    pub open: [bool; 2],
}

impl Plan {
    /// near 是本机直连的网段，不含隧道自己的；servers 是系统原来用的 DNS 服务器。
    ///
    /// 做不到的写在第二项里，其余的照做。
    pub fn new(c: &NetConf, near: &[Prefix], servers: &[IpAddr]) -> (Plan, Vec<&'static str>) {
        let mut p = Plan { addrs: c.addrs.clone(), search: c.search.clone(), mtu: c.mtu, ..Default::default() };
        let mut cannot = vec![];
        if !c.forward.is_empty() || !c.inward.is_empty() {
            cannot.push("手机不能替别的设备转发内网或出口流量");
        }
        if !c.lend.is_empty() || !c.borrow.is_empty() {
            cannot.push("手机不能借用或借出地址");
        }
        for v4 in [true, false] {
            let s = Side::new(c, near, v4);
            // 用着出口，却连地址都没有：IPv4 收进隧道，由节点回绝，本地网段仍然可用；IPv6 由系统直接回绝。
            let blocked = s.exit && !s.any;
            p.open[!v4 as usize] = !blocked || v4;
            if v4 || !blocked {
                s.cover(s.all, &mut p.routes);
            }
            if v4 && blocked {
                p.addrs.push(NOBODY);
            }
        }
        if p.routes.len() > MOST {
            cannot.push("路由太多，手机系统放不下，自定义路由表没有生效");
            let less = NetConf { exits: vec![], direct: vec![], ..c.clone() };
            p.routes = Plan::new(&less, near, servers).0.routes;
        }
        p.dns = c.dns.clone();
        let whole = c.exit.is_some() || c.whole || c.search.is_empty() && c.split.is_empty();
        if !whole {
            // 系统不会按域名分派，只会依次去问。
            p.dns.extend(servers.iter().filter(|a| !c.dns.contains(a)));
        }
        (p, cannot)
    }
    /// 没有要经过隧道的，也就是撤掉网卡。
    pub fn is_empty(&self) -> bool {
        self.addrs.is_empty() && self.routes.is_empty() && self.open == [true; 2]
    }
}

/// 一个地址族的判断依据，与 `linux/host.rs` 的 `plan` 一致。
struct Side {
    all: Prefix,
    /// 有没有这一族的隧道地址。
    any: bool,
    /// 默认路由进隧道，包括进去之后被挡下的。
    exit: bool,
    /// 网络自己的地址段，优先于一切。
    own: Vec<Prefix>,
    /// 选用的内网，和自定义路由表里归某个出口的网段。
    into: Vec<Prefix>,
    /// 走原来网络的。
    back: Vec<Prefix>,
}
impl Side {
    fn new(c: &NetConf, near: &[Prefix], v4: bool) -> Side {
        let zero = if v4 { IpAddr::from(Ipv4Addr::UNSPECIFIED) } else { Ipv6Addr::UNSPECIFIED.into() };
        let mine = |p: &&Prefix| p.is_ipv4() == v4 && !p.is_default();
        let single = |p: &Prefix| *p == Prefix::host(p.addr);
        let within = |list: &[Prefix], p: &Prefix| list.iter().any(|x| x.covers(p));

        let mut own = vec![];
        for a in c.addrs.iter().filter(|a| a.is_ipv4() == v4) {
            own.push(Prefix::host(a.addr));
            own.extend(c.routes.iter().filter(mine).filter(|r| r.contains(a.addr) && !single(r)).max_by_key(|r| r.len));
        }
        let lans: Vec<Prefix> = c.routes.iter().filter(mine).copied().collect();
        let exits: Vec<Prefix> = c.exits.iter().filter(mine).copied().collect();
        let out = |p: &Prefix| c.exit.is_some() || within(&exits, p);
        let direct = |p: &&Prefix| !single(p) && (within(&lans, p) || within(&NOT_PUBLIC, p) && out(p));
        let near = near.iter().filter(|_| c.exit.is_none_or(|e| e.lan)).filter(mine).filter(direct);
        let back = near.chain(c.direct.iter().filter(mine)).copied().collect();

        let any = c.addrs.iter().any(|a| a.is_ipv4() == v4);
        let able = any && c.exit.is_some_and(|e| if v4 { e.v4 } else { e.v6 });
        let exit = c.exit.is_some() && (able || !c.fallback);
        Side { all: Prefix::new(zero, 0), any, exit, own, into: [lans, exits].concat(), back }
    }
    /// 这个地址进不进隧道。
    fn inside(&self, a: IpAddr) -> bool {
        let best = |list: &[Prefix]| list.iter().filter(|p| p.contains(a)).map(|p| p.len).max();
        let (into, back) = (best(&self.into), best(&self.back));
        self.own.iter().any(|p| p.contains(a)) || into > back || self.exit && back.is_none()
    }
    /// 把 p 里进隧道的部分写成尽量少的网段。
    fn cover(&self, p: Prefix, out: &mut Vec<Prefix>) {
        let inner = |list: &[Prefix]| list.iter().filter(|x| x.len > p.len && p.covers(x)).copied().collect::<Vec<_>>();
        let over = |list: &[Prefix]| list.iter().filter(|x| x.covers(&p)).copied().collect::<Vec<_>>();
        let [own, into, back] = [&self.own, &self.into, &self.back].map(|l| (inner(l), over(l)));
        if own.0.is_empty() && into.0.is_empty() && back.0.is_empty() {
            if self.inside(p.addr) {
                out.push(p);
            }
            return;
        }
        // 往下只带用得着的，否则几千个网段要反复看几千遍。
        let s = Side { own: [own.0, own.1].concat(), into: [into.0, into.1].concat(), back: [back.0, back.1].concat(), ..*self };
        let from = out.len();
        let halves = halves(p);
        for h in halves {
            s.cover(h, out);
        }
        if out[from..] == halves {
            out.truncate(from);
            out.push(p);
        }
    }
}
/// 分成两半；p 不能是单个地址。
fn halves(p: Prefix) -> [Prefix; 2] {
    let len = p.len + 1;
    let high = match p.addr {
        IpAddr::V4(a) => IpAddr::from(Ipv4Addr::from(a.to_bits() | 1 << (32 - len))),
        IpAddr::V6(a) => IpAddr::from(Ipv6Addr::from(a.to_bits() | 1 << (128 - len as u32))),
    };
    [Prefix::new(p.addr, len), Prefix::new(high, len)]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Exit, Forward};
    use wwg_base::Rng;

    fn p<const N: usize>(list: [&str; N]) -> Vec<Prefix> {
        list.map(|s| s.parse().unwrap()).to_vec()
    }
    fn into(plan: &Plan, a: &str) -> bool {
        plan.routes.iter().any(|r| r.contains(a.parse().unwrap()))
    }
    fn exit(v4: bool, v6: bool, lan: bool) -> Option<Exit> {
        Some(Exit { v4, v6, lan, from: [None; 2] })
    }
    fn base() -> NetConf {
        NetConf {
            addrs: p(["100.64.0.5", "fd00::5"]),
            routes: p(["100.64.0.0/10", "10.1.0.0/16", "192.168.0.0/16", "fd00::/64", "fd66::/48"]),
            mtu: 1420,
            ..Default::default()
        }
    }

    /// 没有出口：只有网络和选用的内网进隧道；本机直连的网段优先于选用的内网，不优先于网络自己的。
    #[test]
    fn only_the_network() {
        let near = p(["192.168.1.0/24", "100.64.8.0/24", "203.0.113.0/24"]);
        let (x, cannot) = Plan::new(&base(), &near, &[]);
        assert!(cannot.is_empty() && x.open == [true; 2] && !x.is_empty());
        for a in ["100.64.0.9", "100.64.8.1", "10.1.2.3", "192.168.0.1", "192.168.2.1", "fd00::7", "fd66::1"] {
            assert!(into(&x, a), "{a}");
        }
        for a in ["192.168.1.1", "8.8.8.8", "203.0.113.9", "10.2.0.1", "2606::1"] {
            assert!(!into(&x, a), "{a}");
        }
        // 没有挖洞时原样写出，不拆碎。
        assert_eq!(Plan::new(&base(), &[], &[]).0.routes, p(["10.1.0.0/16", "100.64.0.0/10", "192.168.0.0/16", "fd00::/64", "fd66::/48"]));
        // 撤掉网卡。
        assert!(Plan::new(&NetConf { mtu: 1420, ..Default::default() }, &near, &[]).0.is_empty());
    }

    /// 出口：公网一律进隧道，不通的一族也不会漏到原来的网络。
    #[test]
    fn exits_never_leak() {
        let near = p(["192.168.7.0/24", "203.0.113.0/24", "2a00::/64"]);
        let c = NetConf { exit: exit(true, true, true), ..base() };
        let x = Plan::new(&c, &near, &[]).0;
        assert!(["8.8.8.8", "203.0.113.9", "2a00::1", "192.168.8.1"].iter().all(|a| into(&x, a)));
        assert!(!into(&x, "192.168.7.1"));
        // 不许直连本地网段。
        let x = Plan::new(&NetConf { exit: exit(true, true, false), ..base() }, &near, &[]).0;
        assert_eq!(x.routes, p(["0.0.0.0/0", "::/0"]));
        // 出口不支持 IPv6：仍然进隧道，由节点回绝；允许回落时才走原来的网络。
        let c = NetConf { exit: exit(true, false, true), ..base() };
        assert!(into(&Plan::new(&c, &near, &[]).0, "2606::1"));
        let x = Plan::new(&NetConf { fallback: true, ..c }, &near, &[]).0;
        assert!(!into(&x, "2606::1") && into(&x, "fd00::7") && into(&x, "8.8.8.8") && x.open == [true; 2]);
        // 连地址都没有（被移出网络）：两族都不通，本地网段还在。
        let c = NetConf { exit: exit(false, false, true), mtu: 1420, ..Default::default() };
        let x = Plan::new(&c, &near, &[]).0;
        assert!(x.addrs == [NOBODY] && x.open == [true, false] && into(&x, "8.8.8.8") && !into(&x, "192.168.7.1"));
        assert!(Plan::new(&NetConf { fallback: true, ..c }, &near, &[]).0.is_empty());
    }

    /// 自定义路由表：本地的 DHCP 抢不走，指定直连的除外，更具体的优先。
    #[test]
    fn custom_table() {
        let near = p(["203.0.113.0/25", "192.168.1.0/24"]);
        let c = NetConf { exits: p(["203.0.113.0/24", "198.51.0.0/16"]), direct: p(["198.51.100.0/24", "9.9.9.9/32", "100.64.7.0/24"]), ..base() };
        for all in [false, true] {
            let x = Plan::new(&NetConf { exit: exit(true, false, true).filter(|_| all), ..c.clone() }, &near, &[]).0;
            assert!(["203.0.113.9", "203.0.113.200", "198.51.7.1", "100.64.7.1"].iter().all(|a| into(&x, a)));
            assert!(!["198.51.100.7", "9.9.9.9", "192.168.1.9"].iter().any(|a| into(&x, a)));
            assert_eq!(into(&x, "8.8.8.8"), all);
        }
    }

    /// 拆出来的网段互不重叠，合起来与逐个地址判断的结果相同。
    #[test]
    fn pieces_match_the_rules() {
        let mut r = Rng(7);
        for _ in 0..300 {
            // 只在 10.0.0.0/8 的一小块里取，才容易互相重叠。
            let mut some = |most: u64| -> Vec<Prefix> {
                let n = r.next() % most;
                (0..n).map(|_| Prefix::new(Ipv4Addr::from(0x0A00_0000 | (r.next() as u32 & 0x3FF)).into(), 22 + (r.next() % 11) as u8)).collect()
            };
            let c = NetConf { addrs: p(["10.0.0.5"]), routes: some(4), exits: some(4), direct: some(4), ..Default::default() };
            let near = some(3);
            for exit in [None, exit(true, true, true)] {
                let c = NetConf { exit, ..c.clone() };
                let (x, side) = (Plan::new(&c, &near, &[]).0, Side::new(&c, &near, true));
                for a in (0..1024).map(|i| IpAddr::from(Ipv4Addr::from(0x0A00_0000 | i))) {
                    let n = x.routes.iter().filter(|r| r.contains(a)).count();
                    assert_eq!(n, side.inside(a) as usize, "{a} {c:?} {near:?}");
                }
            }
        }
    }

    #[test]
    fn names_and_limits() {
        let [a, b, own]: [IpAddr; 3] = ["192.168.1.1", "1.1.1.1", "100.64.0.1"].map(|x| x.parse().unwrap());
        let c = NetConf { dns: vec![own], split: vec!["corp".into()], ..base() };
        // 只负责一部分域名时，原来的服务器排在后面；全归它管时不能留着，免得漏出去。
        assert_eq!(Plan::new(&c, &[], &[a, b]).0.dns, [own, a, b]);
        assert_eq!(Plan::new(&NetConf { whole: true, ..c.clone() }, &[], &[a, b]).0.dns, [own]);
        assert_eq!(Plan::new(&NetConf { exit: exit(true, true, true), ..c.clone() }, &[], &[a, b]).0.dns, [own]);
        assert!(Plan::new(&base(), &[], &[a, b]).0.dns.is_empty());

        let to = Forward { to: p(["0.0.0.0/0"])[0], masquerade: true };
        assert_eq!(Plan::new(&NetConf { forward: vec![to], borrow: vec![a], ..base() }, &[], &[]).1.len(), 2);
        // 几千个网段很快算完；放不下时说明，并且不影响其余的。
        let many: Vec<Prefix> = (0..20_000u32).map(|i| Prefix::new(Ipv4Addr::from(0x0B00_0000 + i * 512).into(), 24)).collect();
        let t = std::time::Instant::now();
        assert_eq!(Plan::new(&NetConf { exits: many[..7000].to_vec(), ..base() }, &[], &[]).0.routes.len(), 7005);
        let (x, cannot) = Plan::new(&NetConf { exits: many, ..base() }, &[], &[]);
        assert!(cannot.len() == 1 && x.routes.len() == 5 && t.elapsed().as_secs() < 5);
    }
}
