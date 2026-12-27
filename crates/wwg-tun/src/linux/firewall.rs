//! 转发和地址伪装的防火墙规则。每个地址族一份脚本，整体替换。
use super::netlink::{Msg, Netlink};
use crate::Forward;
use crate::cmd::{exists, run};
use std::io;
use std::net::IpAddr;
use std::time::{Duration, Instant};
use wwg_base::{NOT_PUBLIC, Prefix};

/// 从隧道转发进来、需要伪装的包，在转发与出网卡两处之间用这一位传递。
/// 较旧的内核在 postrouting 里看不到入口网卡，iptables 任何版本都看不到。
const BIT: &str = "0x20000000";
/// 要运行命令才能知道的情况，隔这么久再看一次。成员上下线时都会重新设置，不必每次都看。
const LOOK: Duration = Duration::from_secs(3);
/// iptables 里自己的链挂在哪些地方。
const HOOKS: [(&str, &str); 3] = [("filter", "FORWARD"), ("mangle", "FORWARD"), ("nat", "POSTROUTING")];

#[derive(Clone, Copy, PartialEq)]
enum Tool {
    Nft,
    Iptables,
}

/// 一个地址族要放行什么，其余进出隧道的一律丢弃。
#[derive(Default)]
pub struct Pass<'a> {
    /// 从隧道可以去往的网段。
    pub to: &'a [Forward],
    /// 可以主动进入隧道的来源网段。
    pub from: &'a [Prefix],
    /// 借给隧道里的成员的地址：发往它们的可以主动进入隧道；从隧道来、以它们为来源的，照原样转发。
    pub lend: &'a [IpAddr],
    /// 本机的虚拟网桥（容器、虚拟机），可以主动进入隧道。
    pub inside: &'a [String],
    /// 本机直连的网段，不随默认路由一起放行。
    pub near: &'a [Prefix],
    /// 内核已经在跟踪连接：可能有容器把端口发布到了本机的地址上。
    pub tracked: bool,
}

/// 一个地址族已经装上的规则，以及上次运行命令查看的时间。
#[derive(Default)]
pub struct Rules(Option<(Tool, String)>, Option<Instant>);

impl Rules {
    /// 什么都不放行时，两个方向都不转发，也不查连接状态。
    pub fn apply(&mut self, name: &str, v6: bool, c: &Pass) -> io::Result<()> {
        let list = verdicts(v6, c.to, c.near);
        let text = |tool| if tool == Tool::Nft { nft(name, v6, &list, c) } else { iptables(name, v6, &list, c) };
        // 容器自己的规则已经放行了它们的包，不必为此改用 iptables。
        let pass = !(c.to.is_empty() && c.from.is_empty() && c.lend.is_empty());
        let old = self.0.as_ref().filter(|(t, s)| *s == text(*t)).map(|(t, _)| *t);
        let recent = self.1.is_some_and(|t| t.elapsed() < LOOK);
        let (tool, hooked) = match old {
            Some(t) if recent || !pass && t == Tool::Nft => (t, true),
            _ => {
                self.1 = Some(Instant::now());
                choose(name, v6, pass)?
            }
        };
        if old == Some(tool) && if tool == Tool::Nft { present(name, v6) } else { hooked } {
            return Ok(());
        }
        let (text, before) = (text(tool), self.0.clone());
        match tool {
            Tool::Nft => run("nft", &["-f", "-"], &text).map(drop)?,
            Tool::Iptables => {
                let ipt = iptables_name(v6);
                run(&format!("{ipt}-restore"), &["-w", "--noflush"], &text)?;
                // 新的跳转已经排在最前面，再去掉多余的，中间没有空档。没有用过的表不去碰：一查就会装入连接跟踪。
                let has = |s: &str, table: &str| s.contains(&format!("*{table}\n"));
                let chain = &format!("wwg-{name}")[..];
                for (table, hook) in HOOKS {
                    let used = has(&text, table);
                    if !used && !before.as_ref().is_some_and(|(t, s)| *t == Tool::Iptables && has(s, table)) {
                        continue;
                    }
                    // 按内容删除会删掉排在最前面的那条，也就是刚加的，因此按序号从后往前删。
                    let all = run(ipt, &["-w", "-t", table, "-S", hook], "")?;
                    let jumps = all.lines().filter(|l| l.starts_with("-A ")).zip(1..).filter(|(l, _)| *l == format!("-A {hook} -j {chain}"));
                    let old: Vec<i32> = jumps.map(|x| x.1).skip(used as usize).collect();
                    for n in old.into_iter().rev() {
                        run(ipt, &["-w", "-t", table, "-D", hook, &n.to_string()], "")?;
                    }
                    if !used {
                        run(ipt, &["-w", "-t", table, "-F", chain], "")?;
                        run(ipt, &["-w", "-t", table, "-X", chain], "")?;
                    }
                }
            }
        }
        self.0 = Some((tool, text));
        if let Some((t, _)) = before.filter(|(t, _)| *t != tool) {
            let _ = delete(t, name, v6);
        }
        Ok(())
    }
    pub fn remove(&mut self, name: &str, v6: bool) -> io::Result<()> {
        self.0.take().map_or(Ok(()), |(tool, _)| delete(tool, name, v6))
    }
}

/// 删除上次崩溃留下的规则。
pub fn clean(name: &str) {
    for v6 in [false, true] {
        // 多数时候本来就没有，也可能没有这个命令，因此不看结果。
        let _ = delete(Tool::Nft, name, v6);
        // iptables 要运行九次，先看有没有自己的链。
        if run(iptables_name(v6), &["-w", "-S", &format!("wwg-{name}")], "").is_ok() {
            let _ = delete(Tool::Iptables, name, v6);
        }
    }
}

fn iptables_name(v6: bool) -> &'static str {
    if v6 { "ip6tables" } else { "iptables" }
}

/// 优先用 nft。但 Docker 等会把 iptables 的转发默认设为丢弃，别的 nft 表无法推翻它，要放行时只能用 iptables。
/// 用 iptables 时，一并返回自己的链是否还挂着。
fn choose(name: &str, v6: bool, pass: bool) -> io::Result<(Tool, bool)> {
    let (ipt, nft) = (iptables_name(v6), exists("nft"));
    if nft && !pass {
        return Ok((Tool::Nft, false));
    }
    let list = exists(ipt).then(|| run(ipt, &["-w", "-S", "FORWARD"], "").unwrap_or_default());
    match list {
        Some(s) if !nft || s.starts_with("-P FORWARD DROP") => Ok((Tool::Iptables, s.lines().any(|l| l == format!("-A FORWARD -j wwg-{name}")))),
        _ if nft => Ok((Tool::Nft, false)),
        _ => Err(io::Error::new(io::ErrorKind::NotFound, format!("限制转发需要 nft 或 {ipt} 命令，两者都没有找到，请安装 nftables"))),
    }
}

/// 自己的 nft 表还在不在：nft flush ruleset、重新装入 nftables.conf 都会清掉它。直接问内核，不必运行命令。
fn present(name: &str, v6: bool) -> bool {
    const NFTA_TABLE_NAME: u16 = 1;
    let kind = (libc::NFNL_SUBSYS_NFTABLES << 8 | libc::NFT_MSG_GETTABLE) as u16;
    // nfgenmsg：族、版本、保留。
    let family = if v6 { libc::NFPROTO_IPV6 } else { libc::NFPROTO_IPV4 };
    let m = Msg::new(kind, 0, &[family as u8, 0, 0, 0]).attr(NFTA_TABLE_NAME, format!("wwg-{name}\0").as_bytes());
    let r = Netlink::open(libc::NETLINK_NETFILTER, 0).and_then(|mut nl| nl.send(m));
    !r.is_err_and(|e| e.raw_os_error() == Some(libc::ENOENT))
}

fn delete(tool: Tool, name: &str, v6: bool) -> io::Result<()> {
    let chain = &format!("wwg-{name}")[..];
    if tool == Tool::Nft {
        return run("nft", &["delete", "table", if v6 { "ip6" } else { "ip" }, chain], "").map(drop);
    }
    // mangle 和 nat 里可能没有用到。
    let used = |table: &str| table == "filter" || run(iptables_name(v6), &["-w", "-t", table, "-S", chain], "").is_ok();
    let mut r = Ok(());
    for (table, hook) in HOOKS.into_iter().filter(|(t, _)| used(t)) {
        for args in [&["-D", hook, "-j", chain][..], &["-F", chain], &["-X", chain]] {
            r = r.and(run(iptables_name(v6), &[&["-w", "-t", table], args].concat(), "").map(drop));
        }
    }
    r
}

/// 从隧道来的包依次匹配的目的网段，以及放行时要不要伪装；None 表示丢弃。没有匹配上的也丢弃。
fn verdicts(v6: bool, to: &[Forward], near: &[Prefix]) -> Vec<(Prefix, Option<bool>)> {
    let mut list: Vec<_> = to.iter().map(|f| (f.to, Some(f.masquerade))).collect();
    // 网段重叠时以更具体的为准，所以长的排在前面。
    list.sort_by_key(|x| std::cmp::Reverse(x.0.len));
    if let Some(at) = list.iter().position(|x| x.0.is_default()) {
        // 获准当出口，不等于获准访问它所在的内网。IPv6 地址常常是单独分配的，看不出网段，局域网都按 /64 算。
        let near = near.iter().map(|p| if v6 { Prefix::new(p.addr, p.len.min(64)) } else { *p });
        let near = near.filter(|p| !NOT_PUBLIC.iter().any(|n| n.covers(p)) && *p != Prefix::host(p.addr));
        let mut deny: Vec<Prefix> = NOT_PUBLIC.into_iter().chain(near).filter(|p| p.is_ipv4() != v6).collect();
        deny.sort_unstable();
        deny.dedup();
        list.splice(at..at, deny.into_iter().map(|p| (p, None)));
    }
    list
}

/// 以借出的地址为来源的包可以去哪里：公网，以及列出的内网。它就是公网上的一台机器，因此不排除本机直连的公网网段。
fn lent(v6: bool, to: &[Forward]) -> Vec<(Prefix, bool)> {
    let mut list: Vec<_> = to.iter().filter(|f| !f.to.is_default()).map(|f| (f.to, true)).collect();
    list.sort_by_key(|x| std::cmp::Reverse(x.0.len));
    list.extend(NOT_PUBLIC.into_iter().filter(|p| p.is_ipv4() != v6).map(|p| (p, false)));
    list.push((Prefix { addr: if v6 { IpAddr::from([0u16; 8]) } else { IpAddr::from([0u8; 4]) }, len: 0 }, true));
    list
}

impl Pass<'_> {
    /// 有没有可能放行的；没有时不看连接状态，那会让内核跟踪本机的全部连接，每个包都多一次查表。
    fn open(&self) -> bool {
        self.tracked || !(self.to.is_empty() && self.from.is_empty() && self.inside.is_empty() && self.lend.is_empty())
    }
}

/// 只放行声明过的：打开转发开关之后，对端本来可以借道访问本机能到达的任何地方，外面的人也可以借道连进隧道。
/// 目的地址被本机改写过的（ct status dnat），是管理员发布的端口，例如 docker run -p，也放行。
fn nft(name: &str, v6: bool, list: &[(Prefix, Option<bool>)], c: &Pass) -> String {
    let ip = if v6 { "ip6" } else { "ip" };
    let table = format!("table {ip} wwg-{name}");
    let rule = |(p, pass): &(Prefix, Option<bool>)| {
        let act = match pass {
            None => "drop".into(),
            Some(false) => "accept".into(),
            Some(true) => format!("meta mark set meta mark | {BIT} accept"),
        };
        format!("  {ip} daddr {p} {act}\n")
    };
    let rules: String = list.iter().map(rule).collect();
    let (mut reply, mut more) = (String::new(), String::new());
    if c.open() {
        reply = "  ct state established,related accept\n  ct status dnat accept\n".into();
        c.inside.iter().for_each(|i| reply += &format!("  iifname \"{i}\" oifname \"{name}\" accept\n"));
        c.from.iter().filter(|p| p.is_ipv4() != v6).for_each(|p| reply += &format!("  {ip} saddr {p} oifname \"{name}\" accept\n"));
        more = format!(
            " chain clamp {{
  type filter hook forward priority -150; policy accept;
  oifname \"{name}\" tcp flags syn tcp option maxseg size set rt mtu
 }}
"
        );
    }
    let ips = c.lend.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(", ");
    let (mut inward, mut outward) = (String::new(), String::new());
    if !c.lend.is_empty() {
        inward = format!("  {ip} daddr {{ {ips} }} accept\n");
        let act = |ok: bool| if ok { "accept" } else { "drop" };
        outward = lent(v6, c.to).iter().map(|(p, ok)| format!("  {ip} saddr {{ {ips} }} {ip} daddr {p} {}\n", act(*ok))).collect();
        // 写成“改成它自己”，内核就不再问后面的规则：管理员为别的用途写的地址伪装常常不分来源。
        let keep: String = c.lend.iter().map(|a| format!("  oifname != \"{name}\" {ip} saddr {a} snat to {a}\n")).collect();
        more += &format!(" chain keep {{\n  type nat hook postrouting priority 90; policy accept;\n{keep} }}\n");
    }
    if !list.is_empty() {
        more += &format!(
            " chain masq {{
  type nat hook postrouting priority 100; policy accept;
  oifname != \"{name}\" meta mark & {BIT} != 0 masquerade
 }}
"
        );
    }
    // 先保证表存在再删除，三步在同一个事务里，中间没有空档。
    format!(
        "add {table}\ndelete {table}\n{table} {{
 chain pass {{
  type filter hook forward priority 0; policy accept;
  iifname != \"{name}\" oifname != \"{name}\" accept
{reply}{inward}  oifname \"{name}\" drop
{outward}{rules}  drop
 }}
{more}}}
"
    )
}

/// 与上面相同的规则。选用 iptables 时，转发的默认动作可能是丢弃，因此要放行的都明确写出来。
fn iptables(name: &str, v6: bool, list: &[(Prefix, Option<bool>)], c: &Pass) -> String {
    let t = format!("wwg-{name}");
    let pass: String = list.iter().map(|(p, pass)| format!("-A {t} -i {name} -d {p} -j {}\n", if pass.is_some() { "ACCEPT" } else { "DROP" })).collect();
    // MARK 之后还会往下匹配，不伪装的网段要先退出这条链。要丢弃的不必管，filter 表会处理。
    let mark = |(p, pass): &(Prefix, Option<bool>)| {
        pass.map(|masq| format!("-A {t} -i {name} -d {p} -j {}\n", if masq { format!("MARK --or-mark {BIT}") } else { "RETURN".into() }))
    };
    let mark: String = c.lend.iter().map(|a| format!("-A {t} -i {name} -s {a} -j RETURN\n")).chain(list.iter().filter_map(mark)).collect();
    let (mut reply, mut more) = (String::new(), String::new());
    if c.open() {
        for dir in ["-i", "-o"] {
            reply += &format!("-A {t} {dir} {name} -m conntrack --ctstate ESTABLISHED,RELATED,DNAT -j ACCEPT\n");
        }
        c.inside.iter().for_each(|i| reply += &format!("-A {t} -i {i} -o {name} -j ACCEPT\n"));
        c.from.iter().filter(|p| p.is_ipv4() != v6).for_each(|p| reply += &format!("-A {t} -s {p} -o {name} -j ACCEPT\n"));
        more = format!(
            "*mangle
:{t} - [0:0]
-A {t} -o {name} -p tcp --tcp-flags SYN SYN -j TCPMSS --clamp-mss-to-pmtu
{mark}-I FORWARD -j {t}
COMMIT
"
        );
    }
    let inward: String = c.lend.iter().map(|a| format!("-A {t} -d {a} -o {name} -j ACCEPT\n")).collect();
    let target = |ok: bool| if ok { "ACCEPT" } else { "DROP" };
    let lent = lent(v6, c.to);
    let outward: String = c
        .lend
        .iter()
        .flat_map(|a| lent.iter().map(move |(p, ok)| (a, p, target(*ok))))
        .map(|(a, p, act)| format!("-A {t} -i {name} -s {a} -d {p} -j {act}\n"))
        .collect();
    // 改成它自己，见 nft 的那一份。
    let keep: String = c.lend.iter().map(|a| format!("-A {t} ! -o {name} -s {a} -j SNAT --to-source {a}\n")).collect();
    if !list.is_empty() || !keep.is_empty() {
        more += &format!(
            "*nat
:{t} - [0:0]
{keep}-A {t} ! -o {name} -m mark --mark {BIT}/{BIT} -j MASQUERADE
-I POSTROUTING -j {t}
COMMIT
"
        );
    }
    format!(
        "*filter
:{t} - [0:0]
{reply}{inward}-A {t} -o {name} -j DROP
{outward}{pass}-A {t} -i {name} -j DROP
-I FORWARD -j {t}
COMMIT
{more}"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 具体的网段在前，然后排除内网，默认路由最后；没有默认路由时不必排除。
    #[test]
    fn exit_excludes_private_networks() {
        let p = |s: &str| s.parse::<Prefix>().unwrap();
        let near = ["192.168.1.0/24", "203.0.113.0/24", "203.0.113.7", "2a00:1::5", "2a00:1::/64", "fd55::/64"].map(p);
        for (v6, all, lan, hidden) in [(false, "0.0.0.0/0", "192.168.0.0/16", "203.0.113.0/24"), (true, "::/0", "fd55::/48", "2a00:1::/64")] {
            let to = [all, lan].map(|s| Forward { to: p(s), masquerade: true });
            let list = verdicts(v6, &to, &near);
            assert_eq!((list[0], list[list.len() - 1]), ((p(lan), Some(true)), (p(all), Some(true))));
            let deny = &list[1..list.len() - 1];
            assert!(deny.iter().all(|x| x.1.is_none()));
            let want: Vec<Prefix> = NOT_PUBLIC.into_iter().filter(|n| n.is_ipv4() != v6).chain([p(hidden)]).collect();
            assert!(deny.len() == want.len() && want.iter().all(|w| deny.contains(&(*w, None))), "{deny:?}");
            assert_eq!(verdicts(v6, &to[1..], &near), [(p(lan), Some(true))]);

            // 没有启用 IPv6 的机器上，真实的转发测不到，至少核对命令接受这份规则。
            let lend: Vec<IpAddr> = if v6 { ["2a00:1::9", "2a00:1::a"] } else { ["203.0.113.9", "203.0.113.10"] }.map(|a| a.parse().unwrap()).to_vec();
            let out = lent(v6, &to);
            assert_eq!((out[0], out[out.len() - 1]), ((p(lan), true), (p(all), true)));
            assert!(out[1..out.len() - 1].iter().all(|x| !x.1) && !out.iter().any(|x| x.0 == p(hidden)));
            let open = Pass { to: &to, from: &near, lend: &lend, inside: &["docker0".to_string()], near: &near, tracked: true };
            for (cmd, args, text) in [
                ("nft", &["-c", "-f", "-"][..], nft("wwg0", v6, &list, &open)),
                ("nft", &["-c", "-f", "-"], nft("wwg0", v6, &[], &open)),
                ("nft", &["-c", "-f", "-"], nft("wwg0", v6, &[], &Pass::default())),
                (&format!("{}-restore", iptables_name(v6)), &["--test"], iptables("wwg0", v6, &list, &open)),
                (&format!("{}-restore", iptables_name(v6)), &["--test"], iptables("wwg0", v6, &[], &open)),
                ("nft", &["-c", "-f", "-"], nft("wwg0", v6, &[], &Pass { lend: &lend, ..Default::default() })),
                (&format!("{}-restore", iptables_name(v6)), &["--test"], iptables("wwg0", v6, &[], &Pass { lend: &lend, ..Default::default() })),
                (&format!("{}-restore", iptables_name(v6)), &["--test"], iptables("wwg0", v6, &[], &Pass::default())),
            ] {
                // 安全性：没有参数，不会失败。
                if exists(cmd) && unsafe { libc::geteuid() } == 0 {
                    run(cmd, args, &text).unwrap();
                }
            }
        }
    }
}
