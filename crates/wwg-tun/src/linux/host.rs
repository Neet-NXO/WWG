//! 地址、路由、策略路由和内核开关。
use super::dns::{self, Dns};
use super::firewall::{self, Pass, Rules};
use super::lend::{self, Lend};
use super::netlink::{Msg, Netlink, PROTO, find, u32_at};
use crate::addrs::{addresses, networks};
use crate::net::Errors;
use crate::{Forward, NetConf, explain};
use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::OpenOptionsExt;
use std::time::{Duration, Instant};
use wwg_base::{NOT_PUBLIC, Prefix};

/// 专用路由表：57000 + 网卡编号 × 4，再加 `Class`。编号不会重用，据此判断一张表的主人还在不在。
const TABLE: u32 = 57000;
/// 规则的优先级从这里开始，见 `Rule::pref`。用户自己的策略路由通常更靠前，main 表是 32766。
const PREF: u32 = 16000;
/// 最多同时有多少个实例。
const SLOTS: u32 = 60;

/// 一个实例的四张专用表，按这个先后查。
///
/// 默认路由要单独放：内核查到“不可达”就此停下，不受规则里最短长度的限制，会挡住排在后面的其他实例。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Class {
    /// 网络自己的地址段。
    Own,
    /// 选用的内网。
    Lan,
    /// 以借来的地址为来源的包，不论去哪里。
    From,
    /// 出口的默认路由。
    All,
    /// 替别人转发的：从隧道来的包查 main 表，不用本机自己选的出口，否则会被送回隧道。没有专用表。
    Pass,
}
use Class::{All, From, Lan, Own, Pass as Through};
const TABLES: u32 = 4;
/// 专用表里的一条路由：哪张表、目的网段、类型。
type Route = (Class, Prefix, u8);

/// 度量值，同一网段的几种路由由它定先后：先看是否应当走本机直连，再走隧道。
/// 网卡消失（进程崩溃）或地址变动时，内核会删掉经隧道的，由“不可达”接住，不会改走原来的网络。
fn metric(kind: u8) -> u32 {
    match kind {
        libc::RTN_THROW => 5769,
        libc::RTN_UNICAST => 5770,
        _ => 5771,
    }
}

/// 策略路由规则：没有 mark 标记的包查专用表，只接受不短于 len 的网段；没有，或者是 throw 时接着往下，最后到 main 表。
///
/// 隧道的路由不能直接放进 main 表：对端的外层地址常常就在它宣告的网段里，承载的包会绕回隧道。
/// main 表也不能参与比较：DHCP 和路由通告能往里面加任意网段，更具体的路由会把本该加密的流量引到本地。
/// 因此只有本机直连的网段能优先于隧道，以 throw 写进专用表。
#[derive(Clone, Copy, Debug, PartialEq)]
struct Rule {
    v6: bool,
    class: Class,
    len: u8,
    /// 只管以这个地址为来源的包，此时不看标记：承载的包不会以借来的地址为来源。
    from: Option<IpAddr>,
    mark: u32,
}
impl Rule {
    /// 同一类里从长到短，同样长时再按实例。这样几个实例合起来仍是最长前缀优先，
    /// 一个实例当了出口也不会挡住另一个的网段。
    fn pref(&self, slot: u32) -> u32 {
        let row = match self.class {
            Own => 128 - self.len as u32,
            Through => 128,
            Lan => 257 - self.len as u32,
            From => 257,
            All => 258,
        };
        PREF + row * SLOTS + slot
    }
}

/// 指定了网卡的套接字（systemd-resolved、curl --interface）照旧查 main 表，规则排在最前面。
///
/// 内核按网卡挑路由，会跳过经隧道的，接着却会撞上“不可达”；IPv4 这时假定目的就在本地链路上，直接发 ARP 去问，
/// 结果是连不通，或者把包交给了应答的人。
const MAIN: u32 = libc::RT_TABLE_MAIN as u32;

fn default_route(v6: bool) -> Prefix {
    Prefix::new(if v6 { Ipv6Addr::UNSPECIFIED.into() } else { Ipv4Addr::UNSPECIFIED.into() }, 0)
}
fn single(p: &Prefix) -> bool {
    *p == Prefix::host(p.addr)
}

/// 由配置算出专用表和规则。v6：本网卡能否使用 IPv6；stack：内核有没有 IPv6；near：本机直连的网段。
fn plan(c: &NetConf, v6: bool, stack: bool, near: &[Prefix]) -> (BTreeSet<Route>, Vec<Rule>) {
    let (mut routes, mut rules) = (BTreeSet::new(), vec![]);
    for six in [false, true].into_iter().filter(|six| !six || stack) {
        let mine = |p: &&Prefix| p.is_ipv4() != six && !p.is_default();
        let up = !six || v6;

        // 本机地址所在的网段由控制器分配，不与本机原有的网络比较。
        let (mut own, mut has) = (BTreeSet::new(), false);
        for a in c.addrs.iter().filter(|a| a.is_ipv4() != six) {
            let wide = c.routes.iter().filter(mine).filter(|r| r.contains(a.addr) && !single(r)).max_by_key(|r| r.len);
            own.extend(wide.copied().into_iter().chain(Some(Prefix::new(a.addr, a.len)).filter(|p| !single(p))));
            has = up;
        }
        let borrow = c.borrow.iter().filter(|a| a.is_ipv4() != six);
        has |= up && borrow.clone().count() > 0;
        let own: Vec<Prefix> = own.into_iter().collect();
        let within = |list: &[Prefix], p: &Prefix| list.iter().any(|x| x.covers(p));
        let mut lans: Vec<Prefix> = c.routes.iter().filter(mine).filter(|r| !own.contains(r)).copied().collect();

        let exits: BTreeSet<Prefix> = c.exits.iter().filter(mine).filter(|r| !own.contains(r) && !lans.contains(r)).copied().collect();

        // 跳回 main 表的：本机负责转发的网段；允许直连时，还有选用的内网里和（用出口时）内网地址段里的直连网段。
        // 直连的公网地址段不算：地址由 DHCP 说了算，否则把网段设得足够大，就能把去往公网的流量留在本地。
        let out = |p: &Prefix| c.exit.is_some() || exits.iter().any(|x| x.covers(p));
        let direct = |p: &&Prefix| !single(p) && !within(&own, p) && (within(&lans, p) || within(&NOT_PUBLIC, p) && out(p));
        let near = near.iter().filter(|_| c.exit.is_none_or(|e| e.lan)).filter(mine).filter(direct);
        // 用户指定直连的也算，只是不能动本网络自己的地址段。
        let named = c.direct.iter().filter(mine).filter(|p| !within(&own, p));
        let back: Vec<Prefix> = c.forward.iter().map(|f| &f.to).filter(mine).chain(near).chain(named).copied().collect();
        lans.extend(&exits);
        let lend: Vec<Prefix> = c.lend.iter().filter(|a| a.is_ipv4() != six).map(|a| Prefix::host(*a)).collect();
        if (c.exit.is_some() || !exits.is_empty()) && (!lend.is_empty() || c.forward.iter().any(|f| f.to.is_ipv4() != six)) {
            rules.push(Rule { v6: six, class: Through, len: 0, from: None, mark: 0 });
        }

        for (class, list) in [(Own, &[&own[..], &lend].concat()), (Lan, &lans)] {
            for p in list {
                // IPv4 的出口网段用不了时也指向隧道，原因见下面的默认路由。
                let up = up && (has || !exits.contains(p)) || !six && exits.contains(p);
                routes.extend(up.then_some((class, *p, libc::RTN_UNICAST)));
                routes.insert((class, *p, libc::RTN_UNREACHABLE));
            }
            routes.extend(back.iter().filter(|p| within(list, p)).map(|p| (class, *p, libc::RTN_THROW)));
            let mut lens: Vec<u8> = list.iter().map(|p| p.len).collect();
            lens.sort_unstable();
            lens.dedup();
            rules.extend(lens.iter().rev().map(|&len| Rule { v6: six, class, len, from: None, mark: c.mark }));
        }
        for a in borrow.filter(|_| up) {
            routes.extend([libc::RTN_UNICAST, libc::RTN_UNREACHABLE].map(|kind| (From, default_route(six), kind)));
            rules.push(Rule { v6: six, class: From, len: 0, from: Some(*a), mark: 0 });
        }

        let Some(e) = c.exit else { continue };
        let able = has && if six { e.v6 } else { e.v4 };
        if !able && c.fallback {
            continue;
        }
        // 出口或本机不支持 IPv6 时，让 IPv6 立即失败，应用随即改用 IPv4，也不会从原来的网卡漏出去。
        // IPv4 仍然指向隧道，由 wwg-node 回 ICMP 不可达：内核核对来包的来源（rp_filter）时查的也是这些表，
        // 只有“不可达”的话，承载从公网收到的包会全部被丢掉。
        if able || !six {
            routes.insert((All, default_route(six), libc::RTN_UNICAST));
        }
        if !c.fallback {
            routes.insert((All, default_route(six), libc::RTN_UNREACHABLE));
        }
        routes.extend(back.iter().map(|p| (All, *p, libc::RTN_THROW)));
        rules.push(Rule { v6: six, class: All, len: 0, from: None, mark: c.mark });
    }
    (routes, rules)
}

fn family(v4: bool) -> u8 {
    if v4 { libc::AF_INET as u8 } else { libc::AF_INET6 as u8 }
}
fn octets(a: IpAddr) -> Vec<u8> {
    match a {
        IpAddr::V4(a) => a.octets().to_vec(),
        IpAddr::V6(a) => a.octets().to_vec(),
    }
}
/// 已经达到目的的错误不算错误：要删的已经没有，要加的已经存在。
fn settled(r: io::Result<()>, ok: &[i32]) -> io::Result<()> {
    r.or_else(|e| if e.raw_os_error().is_some_and(|c| ok.contains(&c)) { Ok(()) } else { Err(e) })
}
const GONE: &[i32] = &[libc::ENOENT, libc::ESRCH, libc::ENODEV, libc::ENXIO, libc::EADDRNOTAVAIL];

fn table(index: u32, class: Class) -> u32 {
    TABLE + index * TABLES + class as u32
}
/// 一张专用表属于哪张网卡；不是专用表时为 0，没有这样的网卡。
fn owner(table: u32) -> u32 {
    table.checked_sub(TABLE).map_or(0, |t| t / TABLES)
}

/// 走这条路由的连接以哪个地址为来源。没有借来的地址时由内核自己选，反正只有一个。
fn source(c: &NetConf, class: Class, to: &Prefix) -> Option<IpAddr> {
    let same = |a: &&IpAddr| a.is_ipv4() == to.is_ipv4();
    if class == All {
        return c.exit.and_then(|e| e.from[to.addr.is_ipv6() as usize]);
    }
    c.borrow.iter().find(same).and_then(|_| c.addrs.iter().map(|a| &a.addr).find(same).copied())
}
/// from 只在添加经隧道的路由时有用。
fn set_route(nl: &mut Netlink, index: u32, add: bool, (class, to, kind): Route, from: Option<IpAddr>) -> io::Result<()> {
    // rtmsg：族、目的长度、来源长度、tos、表、来源、范围、类型、标志。IPv4 不经网关的路由范围是 link；
    // throw 也要是：别的程序添加路由而没有写明网卡时，内核只按 link 范围的路由找网关，跳过了它就会找到隧道上。
    let scope = if to.is_ipv4() && kind != libc::RTN_UNREACHABLE { libc::RT_SCOPE_LINK } else { libc::RT_SCOPE_UNIVERSE };
    let head = [family(to.is_ipv4()), to.len, 0, 0, 0, PROTO, scope, kind, 0, 0, 0, 0];
    let (cmd, flags) = if add { (libc::RTM_NEWROUTE, libc::NLM_F_CREATE | libc::NLM_F_REPLACE) } else { (libc::RTM_DELROUTE, 0) };
    let mut m = Msg::new(cmd, flags, &head).u32(libc::RTA_TABLE, table(index, class)).u32(libc::RTA_PRIORITY, metric(kind));
    if to.len > 0 {
        m = m.attr(libc::RTA_DST, &octets(to.addr));
    }
    if kind == libc::RTN_UNICAST {
        m = m.u32(libc::RTA_OIF, index);
        if let Some(a) = from {
            m = m.attr(libc::RTA_PREFSRC, &octets(a));
        }
    }
    settled(nl.send(m), if add { &[] } else { GONE })
}

// linux/fib_rules.h
const FRA_SRC: u16 = 2;
const FRA_IIFNAME: u16 = 3;
const FRA_PRIORITY: u16 = 6;
const FRA_FWMARK: u16 = 10;
const FRA_SUPPRESS_PREFIXLEN: u16 = 14;
const FRA_TABLE: u16 = 15;
const FRA_OIFNAME: u16 = 17;
const FRA_PROTOCOL: u16 = 21;
const FR_ACT_TO_TBL: u8 = 1;
const FIB_RULE_INVERT: u32 = 2;

fn set_rule(nl: &mut Netlink, (dev, index): (&str, u32), slot: u32, add: bool, r: Rule) -> io::Result<()> {
    // fib_rule_hdr：族、目的长度、来源长度、tos、表、保留、保留、动作、标志（u32）
    let invert = if r.mark != 0 { FIB_RULE_INVERT } else { 0 };
    let from = r.from.map(octets);
    let head = [&[family(!r.v6), 0, from.as_ref().map_or(0, |a| 8 * a.len() as u8), 0, 0, 0, 0, FR_ACT_TO_TBL][..], &invert.to_ne_bytes()].concat();
    let (cmd, flags) = if add { (libc::RTM_NEWRULE, libc::NLM_F_CREATE | libc::NLM_F_EXCL) } else { (libc::RTM_DELRULE, 0) };
    let mut m = Msg::new(cmd, flags, &head).attr(FRA_PROTOCOL, &[PROTO]).u32(FRA_PRIORITY, r.pref(slot));
    m = match r.class {
        Through => m.u32(FRA_TABLE, MAIN).attr(FRA_IIFNAME, format!("{dev}\0").as_bytes()),
        c => m.u32(FRA_TABLE, table(index, c)),
    };
    if let Some(a) = from {
        m = m.attr(FRA_SRC, &a);
    }
    if r.mark != 0 {
        m = m.u32(FRA_FWMARK, r.mark);
    }
    if r.len > 0 {
        // 结果的前缀不超过这个长度时不算数，继续看下一条规则。
        m = m.u32(FRA_SUPPRESS_PREFIXLEN, r.len as u32 - 1);
    }
    settled(nl.send(m), if add { &[libc::EEXIST] } else { GONE })
}

/// 见 [`MAIN`]。这些规则只有优先级能说明属于哪个实例，见 [`owner_of`]。
fn set_bound(nl: &mut Netlink, slot: u32, add: bool, dev: &str) -> io::Result<()> {
    let head = [libc::AF_INET as u8, 0, 0, 0, 0, 0, 0, FR_ACT_TO_TBL, 0, 0, 0, 0];
    let (cmd, flags) = if add { (libc::RTM_NEWRULE, libc::NLM_F_CREATE | libc::NLM_F_EXCL) } else { (libc::RTM_DELRULE, 0) };
    let m = Msg::new(cmd, flags, &head).attr(FRA_PROTOCOL, &[PROTO]).u32(FRA_PRIORITY, PREF + slot).u32(FRA_TABLE, MAIN);
    settled(nl.send(m.attr(FRA_OIFNAME, format!("{dev}\0").as_bytes())), if add { &[libc::EEXIST] } else { GONE })
}

fn set_addr(nl: &mut Netlink, index: u32, add: bool, a: &Prefix) -> io::Result<()> {
    // ifaddrmsg：族、前缀长度、标志、范围、网卡。地址由控制器保证不重复，不必做 IPv6 的重复检测。
    let head = [&[family(a.is_ipv4()), a.len, libc::IFA_F_NODAD as u8 * !a.is_ipv4() as u8, 0][..], &index.to_ne_bytes()].concat();
    let (cmd, flags) = if add { (libc::RTM_NEWADDR, libc::NLM_F_CREATE | libc::NLM_F_EXCL) } else { (libc::RTM_DELADDR, 0) };
    let ip = octets(a.addr);
    settled(nl.send(Msg::new(cmd, flags, &head).attr(libc::IFA_LOCAL, &ip).attr(libc::IFA_ADDRESS, &ip)), if add { &[libc::EEXIST] } else { GONE })
}

/// 本程序的全部规则：专用表、优先级、列出来的原始内容。内核没有这个地址族时为空。
fn our_rules(nl: &mut Netlink, v6: bool) -> Vec<(u32, u32, Vec<u8>)> {
    let mut ours = vec![];
    let head = [family(!v6), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let _ = nl.dump(Msg::new(libc::RTM_GETRULE, 0, &head), |b| {
        let attrs = b.get(12..).unwrap_or(&[]);
        let num = |k| find(attrs, k).and_then(|v| u32_at(v, 0)).unwrap_or(0);
        if b.first() == Some(&head[0]) && find(attrs, FRA_PROTOCOL) == Some(&[PROTO]) {
            ours.push((num(FRA_TABLE), num(FRA_PRIORITY), b.to_vec()));
        }
    });
    ours
}
/// 一条规则属于哪张网卡。查 main 表的看不出来，与它同一个位置的其他规则是谁的，它就是谁的。
fn owner_of(rule: &(u32, u32, Vec<u8>), all: &[(u32, u32, Vec<u8>)]) -> u32 {
    if rule.0 != MAIN {
        return owner(rule.0);
    }
    let slot = |r: &(u32, u32, Vec<u8>)| r.1.saturating_sub(PREF) % SLOTS;
    all.iter().filter(|r| r.0 != MAIN && slot(r) == slot(rule)).map(|r| owner(r.0)).max_by_key(|i| there(*i)).unwrap_or(0)
}
/// 编号为 i 的网卡还在不在。
fn there(i: u32) -> bool {
    // 安全性：缓冲有 IF_NAMESIZE 字节，正好是要求的长度。
    !unsafe { libc::if_indextoname(i, [0; libc::IF_NAMESIZE].as_mut_ptr()) }.is_null()
}
/// 删除上次留下的规则和专用表：主人（网卡编号）符合 dead 的。
fn purge(nl: &mut Netlink, dead: impl Fn(u32) -> bool) -> io::Result<()> {
    for v6 in [false, true] {
        let mut gone = vec![];
        let all = our_rules(nl, v6);
        for r in &all {
            let i = owner_of(r, &all);
            if dead(i) {
                // 把列出来的内容原样发回去就是删除，iproute2 也是这样做的。
                settled(nl.send(Msg::new(libc::RTM_DELRULE, 0, &r.2)), GONE)?;
                gone.push(i);
            }
        }
        if gone.is_empty() {
            continue;
        }
        let mut routes = vec![];
        nl.dump(Msg::new(libc::RTM_GETROUTE, 0, &[family(!v6), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]), |b| {
            let table = find(b.get(12..).unwrap_or(&[]), libc::RTA_TABLE).and_then(|v| u32_at(v, 0)).unwrap_or(0);
            if table >= TABLE && gone.contains(&owner(table)) {
                routes.push(b.to_vec());
            }
        })?;
        for r in routes {
            settled(nl.send(Msg::new(libc::RTM_DELROUTE, 0, &r)), GONE)?;
        }
    }
    Ok(())
}
/// 本实例在规则优先级里的位置，与还在的其他实例不同。
fn vacant(nl: &mut Netlink, index: u32) -> u32 {
    let rules = [false, true].map(|v6| our_rules(nl, v6)).concat();
    let used: Vec<u32> = rules.iter().filter(|r| there(owner(r.0))).map(|r| r.1.saturating_sub(PREF) % SLOTS).collect();
    // 从网卡编号算起，两个实例恰好同时启动时也不会选到一起。
    (index..index + SLOTS).map(|i| i % SLOTS).find(|s| !used.contains(s)).unwrap_or(index % SLOTS)
}

/// 本机的虚拟网桥：接在上面的只有容器和虚拟机的网卡，没有通往外面的。名字不寻常的不算，它们要写进防火墙脚本。
fn bridges(nl: &mut Netlink) -> Vec<String> {
    // linux/if_link.h
    const IFLA_INFO_KIND: u16 = 1;
    let mut all = vec![];
    // ifinfomsg：族、类型、编号、标志、要改的标志。
    let _ = nl.dump(Msg::new(libc::RTM_GETLINK, 0, &[0; 16]), |b| {
        let attrs = b.get(16..).unwrap_or(&[]);
        let text = |v: &[u8]| String::from_utf8_lossy(v).trim_end_matches('\0').to_string();
        let kind = find(attrs, libc::IFLA_LINKINFO).and_then(|x| find(x, IFLA_INFO_KIND)).map(text).unwrap_or_default();
        let master = find(attrs, libc::IFLA_MASTER).and_then(|v| u32_at(v, 0));
        all.push((u32_at(b, 4), text(find(attrs, libc::IFLA_IFNAME).unwrap_or(&[])), kind, master));
    });
    let outward = |i: &Option<u32>| all.iter().any(|x| x.3.is_some() && x.3 == *i && !["veth", "tun", "dummy"].contains(&&x.2[..]));
    all.iter().filter(|x| x.2 == "bridge" && !outward(&x.0) && super::check_name(&x.1).is_ok()).map(|x| x.1.clone()).collect()
}

// ---- 内核开关 ----
//
// 改动记在 /run/wwg-<实例>.sysctl 里，每行是目的、路径、原值、新值，还原时从后往前。

#[derive(Clone, Copy, Debug, PartialEq)]
enum Why {
    Exit,
    Forward4,
    Forward6,
    /// 代答 IPv6 的邻居查询。
    Proxy6,
}
const NET: &str = "/proc/sys/net";

fn get(path: &str) -> Option<String> {
    Some(fs::read_to_string(path).ok()?.trim().to_string())
}
/// 各网卡（含 all、default）在 net/<dir>/conf 下的同名开关。
fn each_dev(dir: &str, key: &str) -> Vec<String> {
    let it = fs::read_dir(format!("{NET}/{dir}/conf")).into_iter().flatten().flatten();
    it.map(|e| format!("{NET}/{dir}/conf/{}/{key}", e.file_name().to_string_lossy())).collect()
}
/// 转发的总开关。
fn switch(why: Why) -> String {
    format!("{NET}/{}", if why == Why::Forward6 { "ipv6/conf/all/forwarding" } else { "ipv4/ip_forward" })
}
/// 为了某个目的要改哪些开关，总开关在最后。
fn wanted(why: Why) -> Vec<(String, &'static str)> {
    match why {
        // 严格的反向路径检查按“没有标记”的路由核对来源，会丢掉承载收到的包；放宽为只要求来源可达。
        Why::Exit if each_dev("ipv4", "rp_filter").iter().any(|p| get(p).as_deref() == Some("1")) => {
            vec![(format!("{NET}/ipv4/conf/all/rp_filter"), "2")]
        }
        Why::Exit => vec![],
        // 只代答明确登记过的地址。
        Why::Proxy6 => vec![(format!("{NET}/ipv6/conf/all/proxy_ndp"), "1")],
        Why::Forward4 => vec![(switch(why), "1")],
        Why::Forward6 => {
            // 打开 IPv6 转发后，accept_ra = 1 的网卡不再接受路由通告，本机会丢掉自己的默认路由；2 表示照样接受。
            let ra = each_dev("ipv6", "accept_ra").into_iter().filter(|p| get(p).as_deref() == Some("1")).map(|p| (p, "2"));
            ra.chain([(switch(why), "1")]).collect()
        }
    }
}
/// 写转发总开关时，内核会连带改掉另一些开关，写回去也不恢复原样。这里列出还原总开关之后还要纠正的：
/// 路径、原值、到时内核改成的值。IPv6 的要赶在 accept_ra 还原之前写：写入 1 会清掉收到的默认路由。
fn swept(why: Why) -> Vec<(String, String, &'static str)> {
    let dir = match why {
        Why::Exit | Why::Proxy6 => return vec![],
        Why::Forward4 => "ipv4",
        Why::Forward6 => "ipv6",
    };
    let mut v: Vec<_> = each_dev(dir, "forwarding").into_iter().filter_map(|p| Some((get(&p)?, p))).map(|(old, p)| (p, old, "0")).collect();
    if why == Why::Forward4 {
        let p = format!("{NET}/ipv4/conf/all/accept_redirects");
        v.extend(get(&p).map(|old| (p, old, "1")));
    }
    v.retain(|(_, old, new)| old != new);
    v
}

fn state_file(tag: &str) -> String {
    format!("/run/wwg-{tag}.sysctl")
}
/// 几个实例同时启动或退出时轮流进行，否则会互相拿到改了一半的状态。锁在返回值丢弃时放开，进程崩溃时也会。
///
/// 锁的文件只有 root 能打开：谁都能打开的话，普通用户锁住它，事件循环就停在这里。
/// 最多等 wait，到时返回错误；没有地方放锁文件时不锁。
fn exclusive(wait: Duration) -> io::Result<Option<fs::File>> {
    let o = fs::OpenOptions::new().write(true).create(true).truncate(false).mode(0o600).custom_flags(libc::O_NOFOLLOW).open("/run/wwg.lock");
    let (Ok(f), end) = (o, Instant::now() + wait) else { return Ok(None) };
    loop {
        match f.try_lock() {
            Ok(()) => return Ok(Some(f)),
            Err(fs::TryLockError::Error(_)) => return Ok(None),
            Err(fs::TryLockError::WouldBlock) if Instant::now() >= end => {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "另一个实例一直占着 /run/wwg.lock"));
            }
            Err(fs::TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(5)),
        }
    }
}
/// 有记录的全部实例，按文件的后缀找。
fn recorded(kind: &str) -> Vec<String> {
    let it = fs::read_dir("/run").into_iter().flatten().flatten().filter_map(|e| e.file_name().into_string().ok());
    it.filter_map(|f| Some(f.strip_prefix("wwg-")?.strip_suffix(kind)?.to_string())).collect()
}
/// 两个实例是否在同一个网络命名空间里；内核开关是各个命名空间独立的。
fn near(a: &str, b: &str) -> bool {
    a.split_once('@').map(|x| x.1) == b.split_once('@').map(|x| x.1)
}
/// 转发的总开关是不是还有别的程序要用：容器和虚拟机的网卡在，或者管理员在 sysctl 的配置里打开了它。
/// 它们比本程序晚启动时，看到的已经是打开的，从开关本身分辨不出来。
fn shared(why: Why) -> bool {
    let keys = match why {
        Why::Exit | Why::Proxy6 => return false,
        Why::Forward4 => ["net.ipv4.ip_forward", "net.ipv4.conf.all.forwarding"],
        Why::Forward6 => ["net.ipv6.conf.all.forwarding"; 2],
    };
    let list = |d: &str| fs::read_dir(d).into_iter().flatten().flatten().map(|e| e.path()).collect::<Vec<_>>();
    let virt = ["docker", "podman", "br-", "virbr", "cni", "veth", "lxc", "lxd", "incus", "flannel", "cali"];
    let used = list(&format!("{NET}/ipv4/conf")).iter().filter_map(|p| p.file_name()).any(|n| virt.iter().any(|v| n.to_string_lossy().starts_with(v)));
    let on = |l: &str| l.split_once('=').is_some_and(|(k, v)| keys.contains(&&k.trim().trim_start_matches('-').replace('/', ".")[..]) && v.trim() != "0");
    let dirs = ["/etc", "/run", "/usr/local/lib", "/usr/lib"].map(|d| list(&format!("{d}/sysctl.d"))).concat();
    used || dirs.iter().chain([&"/etc/sysctl.conf".into()]).any(|f| fs::read_to_string(f).is_ok_and(|s| s.lines().any(on)))
}
/// 撤销实例 tag 为了 why（None 表示全部）所做的改动，返回剩下的记录。
///
/// 还有别的实例需要同样的开关时不改，只把原值交给它，由最后退出的还原。
fn release(tag: &str, text: &str, why: Option<Why>, err: &mut Errors) -> String {
    let others: Vec<String> = recorded(".sysctl").into_iter().filter(|t| t != tag && near(t, tag) && !super::gone(t)).map(|t| state_file(&t)).collect();
    // 转发要留着的，为它改过的其他开关也一起留着。
    let kept: Vec<String> = [Why::Forward4, Why::Forward6]
        .into_iter()
        .filter(|w| {
            let path = switch(*w);
            get(&path).as_deref() == Some("1") && text.lines().any(|l| l == format!("{w:?} {path} 0 1")) && shared(*w)
        })
        .map(|w| format!("{w:?}"))
        .collect();
    let mut rest = vec![];
    for l in text.lines().rev() {
        let [kind, path, old, new] = l.split(' ').collect::<Vec<_>>()[..] else { continue };
        if why.is_some_and(|w| format!("{w:?}") != kind) {
            rest.insert(0, l);
            continue;
        }
        let needs = |s: &String| s.lines().any(|l| l.split(' ').next() == Some(kind));
        let heir = others.iter().find_map(|f| Some((f, fs::read_to_string(f).ok().filter(needs)?)));
        if let Some((file, theirs)) = heir {
            if old != new {
                err.note(format!("移交 {path} 的原值"), fs::write(file, format!("{l}\n{theirs}")));
            }
        } else if kept.iter().any(|k| k == kind) {
            if path == switch(Why::Forward4) || path == switch(Why::Forward6) {
                eprintln!("{path} 仍为 1，没有还原：本机的容器、虚拟机或 sysctl 设置还要用它");
            }
        } else if path.starts_with(NET) && get(path).is_some_and(|v| v == new) {
            // 期间被别人改成其他值的，不再动它。
            err.note(format!("还原 {path}"), fs::write(path, old));
        }
    }
    rest.iter().map(|l| format!("{l}\n")).collect()
}
/// 清理已经不在的实例留下的开关、防火墙规则和借出的地址。tag 是刚启动的本实例，它的记录一定是上次留下的。
fn clean_records(nl: &mut Netlink, tag: &str) {
    // 别的命名空间里的改动，这里还原不了；它还在的时候，记录要留给以后在那里启动的实例。
    let over = |t: &String| super::gone(t) && (near(t, tag) || !super::pinned(t));
    for t in recorded(".lend").into_iter().filter(|t| t != tag && over(t)) {
        let file = lend::file(&t);
        if near(&t, tag) {
            lend::restore(nl, &file);
        }
        let _ = fs::remove_file(file);
    }
    for t in recorded(".sysctl").into_iter().filter(|t| t == tag || over(t)) {
        let file = state_file(&t);
        // 别的命名空间如果已经不在，它的开关和规则也随之消失，只剩这个文件。
        if near(&t, tag) {
            release(&t, &fs::read_to_string(&file).unwrap_or_default(), None, &mut Errors::default());
            firewall::clean(t.split('@').next().unwrap_or_default());
        }
        let _ = fs::remove_file(file);
    }
}

// ---- 汇总 ----

/// 事件循环里等锁的时间；启动和退出时可以多等一会儿。
const BRIEF: Duration = Duration::from_millis(300);
const PATIENT: Duration = Duration::from_secs(3);

/// 已经生效的状态。
pub struct Host {
    name: String,
    tag: String,
    index: u32,
    slot: u32,
    nl: Netlink,
    mtu: u16,
    addrs: Vec<Prefix>,
    routes: BTreeSet<Route>,
    rules: Vec<Rule>,
    /// 上次崩溃留下的规则还在。
    stale: bool,
    /// 改过的内核开关，与记录文件的内容相同。
    saved: String,
    fire: [Rules; 2],
    lend: Lend,
    dns: Dns,
}

impl Host {
    pub fn new(name: &str) -> io::Result<Host> {
        super::check_name(name)?; // 来自 from_fd 时可能没有名字
        let _lock = exclusive(PATIENT); // 等不到也要清理
        let (index, tag, mut nl) = (super::index(name)?, super::tag(name), Netlink::new()?);
        // 同一张网卡上的现在就删，否则与新的混在一起；其余的等第一次 apply 装好新的再删，断网保护中途不会失效。
        purge(&mut nl, |i| i == index).map_err(|e| explain("清理上次留下的路由规则", e))?;
        let slot = vacant(&mut nl, index);
        clean_records(&mut nl, &tag);
        let lend = Lend::new(&mut nl, &tag);
        firewall::clean(name);
        let dns = Dns::new(tag.clone()).map_err(|e| explain("还原上次改过的 DNS 设置", e))?;
        Ok(Host {
            name: name.into(),
            tag,
            index,
            slot,
            nl,
            mtu: 0,
            addrs: vec![],
            routes: BTreeSet::new(),
            rules: vec![],
            stale: true,
            saved: String::new(),
            fire: Default::default(),
            lend,
            dns,
        })
    }

    /// 为了 why 打开或还原内核开关。
    fn sysctl(&mut self, why: Why, on: bool, err: &mut Errors) {
        let kind = format!("{why:?} ");
        if on == self.saved.lines().any(|l| l.starts_with(&kind)) {
            return;
        }
        // 以文件为准：别的实例退出时可能把原值加了进来。写不进去只影响崩溃和多个实例的情况。
        let file = state_file(&self.tag);
        if let Ok(s) = fs::read_to_string(&file) {
            self.saved = s;
        }
        if on {
            let (mut ok, list) = (true, wanted(why));
            let last = list.len().saturating_sub(1);
            for (i, (path, new)) in list.into_iter().enumerate() {
                let old = get(&path).unwrap_or_default();
                if i == last && old != new {
                    self.saved.extend(swept(why).into_iter().map(|(p, old, new)| format!("{kind}{p} {old} {new}\n")));
                }
                if old == new || err.note(format!("设置 {path}"), fs::write(&path, new)) {
                    // 已经合适的也要记下，别的实例退出时才知道这里还需要。
                    self.saved += &format!("{kind}{path} {old} {new}\n");
                } else {
                    ok = false;
                }
            }
            if !ok {
                self.saved = release(&self.tag, &self.saved, Some(why), err); // 下次 apply 再从头设置
            }
        } else {
            self.saved = release(&self.tag, &self.saved, Some(why), err);
        }
        let _ = if self.saved.is_empty() { fs::remove_file(file) } else { fs::write(file, &self.saved) };
    }

    pub fn apply(&mut self, c: &NetConf) -> io::Result<()> {
        let mut err = Errors::default();
        // 没有要经过隧道的，也就是停用或者还原。
        let idle = *c == NetConf { mtu: c.mtu, mark: c.mark, ..Default::default() };
        let lock = exclusive(if idle { PATIENT } else { BRIEF });
        // 等不到时先做只涉及本实例的，其余的留给下次；退出时没有下次，照做。
        let alone = lock.is_ok() || idle;
        if let Err(e) = &lock {
            err.note("转发和 DNS 没有更新，稍后再试", Err::<(), _>(io::Error::new(e.kind(), e.to_string())));
        }
        let bad = |s: String| io::Result::<()>::Err(io::Error::new(io::ErrorKind::InvalidInput, s));
        let mut c = c.clone();
        if (c.exit.is_some() || !c.exits.is_empty()) && c.mark == 0 {
            err.note("出口", bad("必须给承载套接字设置 fwmark，否则隧道自己的包也会进隧道".into()));
            (c.exit, c.exits) = (None, vec![]);
        }
        if c.routes.iter().chain(&c.exits).chain(&c.direct).any(|r| r.is_default()) {
            err.note("路由", bad("默认路由请用 exit 设置".into()));
        }
        let all = c.exit.is_some() || c.whole || c.search.is_empty() && c.split.is_empty();
        c.search.retain(|d| dns::check_domain(d) || err.note("搜索域", bad(format!("不是合法的域名：{d:?}"))));
        c.split.retain(|d| dns::check_domain(d));
        if !all && c.search.is_empty() && c.split.is_empty() {
            c.dns.clear(); // 本来只交出这些域名，全都不合法时不能变成交出全部
        }

        let i = self.index;
        if c.mtu != 0 && c.mtu != self.mtu && err.note("设置 MTU", crate::check_mtu(c.mtu).and_then(|()| self.nl.link(i, c.mtu, None))) {
            self.mtu = c.mtu;
        }
        // MTU 小于 1280 或用户禁用了 IPv6 时，这张网卡不能用 IPv6；这不算错误，跳过即可。
        let stack = fs::exists(format!("{NET}/ipv6/conf/all")).unwrap_or(false);
        let v6 = get(&format!("{NET}/ipv6/conf/{}/disable_ipv6", self.name)).is_some_and(|v| v == "0");

        // 地址。先删后加：IPv4 删除主地址时，同网段后加的地址会一并消失。
        let want: Vec<Prefix> = c.addrs.iter().copied().chain(c.borrow.iter().map(|a| Prefix::host(*a))).filter(|a| a.is_ipv4() || v6).collect();
        let (mut removed, nl) = (false, &mut self.nl);
        self.addrs.retain(|a| {
            want.contains(a) || {
                removed = true;
                !err.note(format!("删除地址 {a}"), set_addr(nl, i, false, a))
            }
        });
        // 删过地址时全部重加一遍：删掉的若是主地址，保留下来的可能已经一并消失。
        for a in want {
            let have = self.addrs.contains(&a);
            if (!have || removed) && err.note(format!("添加地址 {a}"), set_addr(nl, i, true, &a)) && !have {
                self.addrs.push(a);
            }
        }

        // 路由和规则。先加路由再加规则，先删规则再删路由，中途不会有包走错。
        if alone {
            self.sysctl(Why::Exit, c.exit.is_some() || !c.exits.is_empty(), &mut err);
        }
        let near = networks(&self.name);
        let (routes, rules) = plan(&c, v6, stack, &near);
        let (nl, before) = (&mut self.nl, err.count());
        // systemd-networkd 每次启动都会删掉不是它配置的路由和规则。少了就全部重装。
        let now = [false, true].map(|v6| our_rules(nl, v6));
        let through = Rule { v6: false, class: Through, len: 0, from: None, mark: 0 }.pref(self.slot);
        let lost = now.iter().flatten().filter(|r| owner(r.0) == i || (r.0, r.1) == (MAIN, through)).count() < self.rules.len();
        // 路由每次都重设：总共没有几条，而网卡停用过、最后一个 IPv4 地址被删过，或者别的程序动过手，它们都会消失。
        for r in &routes {
            if err.note(format!("添加路由 {}", r.1), set_route(nl, i, true, *r, source(&c, r.0, &r.1))) {
                self.routes.insert(*r);
            }
        }
        let virt = if idle { vec![] } else { bridges(nl) };
        let v4 = rules.iter().any(|r| !r.v6);
        let devs: BTreeSet<String> = addresses().into_iter().filter(|x| v4 && x.1.is_ipv4() && x.0 != self.name && !virt.contains(&x.0)).map(|x| x.0).collect();
        let mine = now[0].iter().filter(|r| (r.0, r.1) == (MAIN, PREF + self.slot));
        let have: BTreeSet<String> =
            mine.filter_map(|r| find(r.2.get(12..)?, FRA_OIFNAME)).map(|v| String::from_utf8_lossy(v).trim_end_matches('\0').to_string()).collect();
        for d in devs.difference(&have) {
            err.note(format!("添加 {d} 的路由规则"), set_bound(nl, self.slot, true, d));
        }
        for r in &rules {
            if (lost || !self.rules.contains(r)) && err.note("添加路由规则", set_rule(nl, (&self.name, i), self.slot, true, *r)) && !self.rules.contains(r)
            {
                self.rules.push(*r);
            }
        }
        for d in have.difference(&devs) {
            err.note(format!("删除 {d} 的路由规则"), set_bound(nl, self.slot, false, d));
        }
        self.rules.retain(|r| rules.contains(r) || !err.note("删除路由规则", set_rule(nl, (&self.name, i), self.slot, false, *r)));
        self.routes.retain(|r| routes.contains(r) || !err.note(format!("删除路由 {}", r.1), set_route(nl, i, false, *r, None)));
        if self.stale && err.count() == before {
            self.stale = !err.note("清理上次留下的路由规则", purge(nl, |i| !there(i)));
        }

        // 转发。防火墙规则先于转发开关生效，后于它撤销。
        for (six, why) in [(false, Why::Forward4), (true, Why::Forward6)] {
            let to: Vec<Forward> = c.forward.iter().copied().filter(|f| f.to.is_ipv4() != six && (!six || stack)).collect();
            let from: Vec<Prefix> = c.inward.iter().copied().filter(|p| p.is_ipv4() != six && (!six || stack)).collect();
            let lend: Vec<IpAddr> = c.lend.iter().copied().filter(|a| a.is_ipv4() != six && (!six || stack)).collect();
            let need = !(to.is_empty() && from.is_empty() && lend.is_empty());
            if !need && alone {
                self.sysctl(why, false, &mut err);
            }
            let on = need || get(&switch(why)).as_deref() == Some("1");
            let tracked = on && get(&format!("{NET}/netfilter/nf_conntrack_count")).is_some_and(|n| n != "0");
            let pass = Pass { to: &to, from: &from, lend: &lend, inside: if on { &virt } else { &[] }, near: &near, tracked };
            let fire = &mut self.fire[six as usize];
            // 没有获准的网段时也要装：本机可能早就为别的用途打开了转发。
            let mut r = if idle || six && !stack { fire.remove(&self.name, six) } else { fire.apply(&self.name, six, &pass) };
            if !on {
                r = Ok(()); // 没有打开转发，装不上（例如没有 nft 命令）也无妨
            }
            if err.note(if six { "设置 IPv6 转发规则" } else { "设置转发规则" }, r) && need && alone {
                self.sysctl(why, true, &mut err);
            }
            if six && alone {
                self.sysctl(Why::Proxy6, !lend.is_empty(), &mut err);
            }
        }
        // 转发准备好了才改送隧道，否则这期间的包会被丢掉。
        let lend: Vec<IpAddr> = c.lend.iter().copied().filter(|a| a.is_ipv4() || stack).collect();
        self.lend.apply(&mut self.nl, &lend, (&self.name, i), c.mark, &mut err);

        if alone {
            err.note("设置 DNS", self.dns.apply(&self.name, &c.dns, &c.search, &c.split, all));
        }
        err.done()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Exit;

    fn p<const N: usize>(list: [&str; N]) -> [Prefix; N] {
        list.map(|s| s.parse().unwrap())
    }
    /// 一台机器：能否使用 IPv6、内核有没有 IPv6、网卡是否还在、直连的网段、main 表。
    struct Pc {
        v6: bool,
        stack: bool,
        alive: bool,
        near: Vec<Prefix>,
        main: Vec<Prefix>,
    }
    /// 按内核的办法查：依次执行规则，返回命中的是专用表还是 main 表，以及路由类型。
    fn lookup(c: &NetConf, pc: &Pc, to: &str, mark: u32) -> (&'static str, u8) {
        lookup_from(c, pc, None, to, mark)
    }
    fn lookup_from(c: &NetConf, pc: &Pc, from: Option<IpAddr>, to: &str, mark: u32) -> (&'static str, u8) {
        let (routes, mut rules) = plan(c, pc.v6, pc.stack, &pc.near);
        rules.sort_by_key(|r| r.pref(0));
        let to: IpAddr = to.parse().unwrap();
        for r in rules.iter().filter(|r| r.v6 == to.is_ipv6() && (r.mark == 0 || r.mark != mark) && (r.from.is_none() || r.from == from)) {
            // 网卡消失时，内核会删掉经过它的路由。
            let live = routes.iter().filter(|x| x.0 == r.class && x.1.contains(to) && (pc.alive || x.2 != libc::RTN_UNICAST));
            match live.max_by_key(|x| (x.1.len, std::cmp::Reverse(metric(x.2)))) {
                None | Some((_, _, libc::RTN_THROW)) => {}
                Some((_, p, libc::RTN_UNICAST)) if p.len < r.len => {}
                Some((_, _, kind)) => return ("tun", *kind),
            }
        }
        ("main", if pc.main.iter().any(|p| p.contains(to)) { libc::RTN_UNICAST } else { 0 })
    }
    const TUN: (&str, u8) = ("tun", libc::RTN_UNICAST);
    const HOME: (&str, u8) = ("main", libc::RTN_UNICAST);
    const BLOCK: (&str, u8) = ("tun", libc::RTN_UNREACHABLE);

    /// IPv6 的路由在没有启用 IPv6 的机器上测不到，这里核对算出来的结果。
    #[test]
    fn plan_never_leaks() {
        // 直连的：内网、与选用的内网重合的、公网地址、与地址池重合的。
        let near = p(["172.20.1.0/24", "fd55::/64", "10.1.5.0/24", "fd66:0:0:5::/64", "203.0.0.0/8", "2a00::/16", "100.64.8.0/24", "fd00::/112"]);
        // 本地的 DHCP 或路由通告下发的，都比默认路由具体，有的比隧道的网段还具体。
        let evil = p(["0.0.0.0/1", "128.0.0.0/1", "2000::/4", "100.64.0.9/32", "fd00::9/128", "10.1.6.0/24", "fd66:0:0:6::/64"]);
        let far = p(["0.0.0.0/0", "::/0", "192.168.9.0/24", "fd99::/64"]);
        let main = [&near[..], &evil, &far].concat();
        let base = NetConf {
            addrs: p(["100.64.0.5", "fd00::5"]).to_vec(),
            routes: p(["100.64.0.0/10", "10.1.0.0/16", "192.168.0.0/16", "fd00::/64", "fd66::/48", "::/0"]).to_vec(),
            forward: p(["192.168.9.0/24", "fd99::/64", "0.0.0.0/0", "::/0"]).map(|to| Forward { to, masquerade: true }).to_vec(),
            mark: 9,
            ..Default::default()
        };
        let pc = |bits: u32| {
            let [v6, stack, alive] = [0, 1, 2].map(|b| bits >> b & 1 == 1);
            Pc { v6: v6 && stack, stack, alive, near: near.to_vec(), main: main.clone() }
        };
        for i in 0..8 {
            let pc = pc(i);
            let get = |to| lookup(&base, &pc, to, 0);
            // 没有出口：只有直连的网段能优先于选用的内网；地址池里的一律走隧道。
            let tun = if pc.alive { TUN } else { BLOCK };
            assert_eq!(["100.64.1.1", "100.64.0.9", "100.64.8.1", "10.1.2.3", "10.1.6.1", "192.168.1.1"].map(get), [tun; 6]);
            assert_eq!(["10.1.5.3", "192.168.9.1", "8.8.8.8", "172.20.1.9"].map(get), [HOME; 4]);
            if pc.stack {
                let tun = if pc.v6 { tun } else { BLOCK };
                assert_eq!(["fd00::7", "fd00::9", "fd66::1", "fd66:0:0:6::1"].map(get), [tun; 4]);
                assert_eq!(["fd66:0:0:5::1", "2606::1", "fd55::1"].map(get), [HOME; 3]);
            }
        }
        for i in 0..256 {
            let pc = pc(i);
            let [v4, v6, lan, fallback, named] = [3, 4, 5, 6, 7].map(|b| i >> b & 1 == 1);
            let mut c = NetConf { exit: Some(Exit { v4, v6, lan, from: [None; 2] }), fallback, ..base.clone() };
            if !named {
                (c.addrs, c.routes, c.forward) = (vec![], vec![], vec![]); // 被移出网络，只剩断网保护
            }
            let get = |to| lookup(&c, &pc, to, 0);
            // 去往公网的：能走隧道就走，否则不可达；只有明说允许时才走原来的网络。
            let want = |able: bool, six: bool| match (able, pc.alive) {
                (true, true) => TUN,
                (_, _) if fallback => HOME,
                (false, true) if !six => TUN, // 进程回 ICMP 不可达
                _ => BLOCK,
            };
            let out = want(v4 && named, false);
            assert_eq!(["8.8.8.8", "203.0.113.9", "192.0.2.1"].map(get), [out; 3], "{c:?}");
            assert_eq!(get("172.20.1.9"), if lan { HOME } else { out });
            if named {
                let tun = if pc.alive { TUN } else { BLOCK };
                assert_eq!(["100.64.0.9", "100.64.8.1", "10.1.6.1"].map(get), [tun; 3]);
                assert_eq!(get("10.1.5.3"), if lan { HOME } else { tun });
                assert_eq!(get("192.168.9.1"), HOME); // 要转发的网段始终可达
            }
            if pc.stack {
                let out = want(v6 && pc.v6 && named, true);
                assert_eq!(["2606::1", "2a00::1"].map(get), [out; 2], "{c:?}");
                assert_eq!(get("fd55::1"), if lan { HOME } else { out });
                if named {
                    assert_eq!(["fd00::7", "fd00::9"].map(get), [if pc.v6 && pc.alive { TUN } else { BLOCK }; 2]);
                    assert_eq!(get("fd99::1"), HOME);
                }
            }
            // 承载自己的包无论去哪里都不进隧道。
            for to in ["8.8.8.8", "10.1.2.3", "100.64.1.1", "2606::1", "fd00::9"] {
                assert_eq!(lookup(&c, &pc, to, 9).0, "main");
            }
        }
    }

    /// 自定义的出口网段：本地的 DHCP 抢不走，指定直连的除外，更具体的优先；不影响其余流量。
    #[test]
    fn custom_exits() {
        let near = p(["203.0.113.0/25", "192.168.1.0/24"]);
        let main = p(["0.0.0.0/0", "203.0.113.0/25", "192.168.1.0/24"]);
        for (alive, all, lan) in [(true, false, true), (true, true, true), (false, true, true), (true, true, false)] {
            let c = NetConf {
                addrs: p(["100.64.0.5"]).to_vec(),
                routes: p(["100.64.0.0/10", "10.1.0.0/16"]).to_vec(),
                exits: p(["203.0.113.0/24", "198.51.0.0/16", "2001:4860::/32"]).to_vec(),
                direct: p(["198.51.100.0/24", "9.9.9.9/32", "100.64.7.0/24"]).to_vec(),
                exit: all.then_some(Exit { v4: true, v6: false, lan, from: [None; 2] }),
                mark: 9,
                ..Default::default()
            };
            let pc = Pc { v6: true, stack: true, alive, near: near.to_vec(), main: main.to_vec() };
            let get = |to| lookup(&c, &pc, to, 0);
            let tun = if alive { TUN } else { BLOCK };
            assert_eq!(["203.0.113.9", "203.0.113.200", "198.51.7.1", "100.64.7.1"].map(get), [tun; 4]);
            assert_eq!(["198.51.100.7", "9.9.9.9"].map(get), [HOME; 2]);
            assert_eq!(get("8.8.8.8"), if all { tun } else { HOME });
            assert_eq!(get("192.168.1.9"), if all && !lan { tun } else { HOME });
            assert_eq!(get("2001:4860::1"), BLOCK); // 本机没有 IPv6 地址
            assert_eq!(lookup(&c, &pc, "203.0.113.9", 9), HOME);
            // 大到盖住了内网地址段的，也不影响访问本地的局域网。
            let c = NetConf { exits: p(["128.0.0.0/1"]).to_vec(), direct: vec![], ..c };
            assert_eq!(["203.0.113.9", "192.168.1.9"].map(|to| lookup(&c, &pc, to, 0)), [tun, if all && !lan { tun } else { HOME }]);
        }
    }

    /// 以借来的地址为来源的，不论有没有用出口、去哪里，都不会从本地网络出去；借出的地址总是进隧道，本机直连的网段抢不走。
    #[test]
    fn borrowed_addresses_stay_inside() {
        let [mine, mine6]: [IpAddr; 2] = ["203.0.113.9", "2001:db8::9"].map(|x| x.parse().unwrap());
        let near = p(["203.0.113.0/24", "192.168.1.0/24", "2001:db8::/64"]);
        let main = p(["0.0.0.0/0", "::/0", "203.0.113.0/24", "192.168.1.0/24", "2001:db8::/64"]);
        for i in 0..16 {
            let [alive, all, lan, v6] = [0, 1, 2, 3].map(|b| i >> b & 1 == 1);
            let c = NetConf {
                addrs: p(["100.64.0.5", "fd00::5"]).to_vec(),
                routes: p(["100.64.0.0/10", "fd00::/64"]).to_vec(),
                direct: p(["8.8.0.0/16"]).to_vec(),
                exit: all.then_some(Exit { v4: true, v6: true, lan, from: [Some(mine), Some(mine6)] }),
                borrow: vec![mine, mine6],
                lend: vec!["203.0.113.77".parse().unwrap(), "2001:db8::77".parse().unwrap()],
                mark: 9,
                ..Default::default()
            };
            let pc = Pc { v6, stack: true, alive, near: near.to_vec(), main: main.to_vec() };
            let tun = if alive { TUN } else { BLOCK };
            for to in ["8.8.8.8", "1.1.1.1", "192.168.1.9", "203.0.113.1", "100.64.0.7", "203.0.113.77"] {
                assert_eq!(lookup_from(&c, &pc, Some(mine), to, 0), tun, "{to} {i}");
            }
            assert_eq!(lookup(&c, &pc, "203.0.113.77", 0), tun);
            assert_eq!(lookup(&c, &pc, "8.8.8.8", 0), HOME);
            assert_eq!(lookup(&c, &pc, "1.1.1.1", 0), if all { tun } else { HOME });
            if v6 {
                assert_eq!(["2606::1", "2001:db8::1"].map(|to| lookup_from(&c, &pc, Some(mine6), to, 0)), [tun; 2]);
            }
            // 出口的流量用借来的地址，网络内部的仍用隧道地址。
            let own = [All, From, Own, Lan].map(|class| source(&c, class, &default_route(false)));
            assert_eq!(own, [all.then_some(mine), Some(c.addrs[0].addr), Some(c.addrs[0].addr), Some(c.addrs[0].addr)]);
            assert_eq!(source(&NetConf { borrow: vec![], ..c }, Own, &default_route(true)), None);
        }
    }

    /// 优先级都要在 main 表之前，两类规则和不同的实例不能重合。
    #[test]
    fn rule_order() {
        let rule = |class, len| Rule { v6: true, class, len, from: None, mark: 0 };
        let order = [rule(Own, 128), rule(Own, 1), rule(Through, 0), rule(Lan, 128), rule(Lan, 1), rule(From, 0), rule(All, 0)];
        assert!(order.windows(2).all(|w| w[0].pref(SLOTS - 1) < w[1].pref(0)));
        assert!(order[0].pref(0) >= PREF && order[6].pref(SLOTS - 1) < 32766);
    }

    /// 自己也用别的出口时，替别人转发的仍从本机的网络出去；回给成员和借出去的地址的，仍进隧道。
    #[test]
    fn exits_behind_exits() {
        let lent: IpAddr = "203.0.113.77".parse().unwrap();
        let base = NetConf { addrs: p(["100.64.0.5"]).to_vec(), routes: p(["100.64.0.0/10"]).to_vec(), mark: 9, ..Default::default() };
        let exit = Some(Exit { v4: true, v6: false, lan: true, from: [None; 2] });
        let forward = p(["0.0.0.0/0"]).map(|to| Forward { to, masquerade: true }).to_vec();
        for (c, want) in [
            (NetConf { exit, forward: forward.clone(), ..base.clone() }, vec![false]),
            (NetConf { exits: p(["8.0.0.0/8"]).to_vec(), forward: forward.clone(), ..base.clone() }, vec![false]),
            (NetConf { exit, lend: vec![lent], ..base.clone() }, vec![false]),
            (NetConf { exit, ..base.clone() }, vec![]),
            (NetConf { forward, ..base.clone() }, vec![]),
        ] {
            let (routes, rules) = plan(&c, true, true, &[]);
            let through: Vec<&Rule> = rules.iter().filter(|r| r.class == Through).collect();
            assert_eq!(through.iter().map(|r| r.v6).collect::<Vec<_>>(), want);
            assert!(!routes.iter().any(|r| r.0 == Through));
            for r in through {
                let before: Vec<Class> = rules.iter().filter(|x| x.v6 == r.v6 && x.pref(0) < r.pref(0)).map(|x| x.class).collect();
                assert!(!before.is_empty() && before.iter().all(|c| *c == Own));
                assert!(c.lend.iter().all(|a| routes.contains(&(Own, Prefix::host(*a), libc::RTN_UNICAST))));
            }
        }
    }
}
