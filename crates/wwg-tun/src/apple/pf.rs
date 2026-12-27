//! 作为内网路由或出口时的防火墙规则（pf）：地址伪装，以及只放行声明过的网段。
//!
//! 规则放在系统自带的 `com.apple/*` 之下，不改 /etc/pf.conf，也不碰别人的规则。
use crate::net::verdicts;
use crate::{Forward, NetConf};
use std::net::IpAddr;
use wwg_base::Prefix;

pub fn anchor(name: &str) -> String {
    format!("com.apple/wwg-{name}")
}

/// 本机的物理网卡：名字、直连的网段、IPv6 公网地址。
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Nic {
    pub name: String,
    pub near: Vec<Prefix>,
    pub global: Option<IpAddr>,
}

/// 不转发时没有规则：系统本来就不转发，也就不必为此打开防火墙。
pub fn rules(name: &str, c: &NetConf, nics: &[Nic]) -> String {
    if c.forward.is_empty() {
        return String::new();
    }
    let (mut nat, mut filter) = (String::new(), String::new());
    for six in [false, true] {
        let ip = if six { "inet6" } else { "inet" };
        let to: Vec<Forward> = c.forward.iter().filter(|f| f.to.is_ipv4() != six).copied().collect();
        let near: Vec<Prefix> = nics.iter().flat_map(|n| &n.near).filter(|p| p.is_ipv4() != six).copied().collect();
        let list = verdicts(six, &to, &near);
        // 在进隧道网卡的一侧做记号，出物理网卡时才知道是从隧道来的。
        if list.iter().any(|x| x.1 == Some(true)) {
            for n in nics {
                // IPv6 网卡上总有链路本地地址，要指明用哪个。
                let from = if six { n.global.map(|a| a.to_string()) } else { Some(format!("({}:0)", n.name)) };
                nat.extend(from.map(|from| format!("nat on {} {ip} all tagged wwg-{name} -> {from}\n", n.name)));
            }
        }
        // 本机自己的连接不必记状态；它们也可能在规则装上之前就已建立。
        filter += &format!("pass in quick on {name} {ip} from any to (self) no state\n");
        for (p, act) in list {
            filter += &match act {
                None => format!("block drop in quick on {name} {ip} from any to {p}\n"),
                Some(nat) => {
                    let tag = if nat { format!(" tag wwg-{name}") } else { String::new() };
                    format!("pass in quick on {name} {ip} from any to {p} flags any{tag} keep state\n")
                }
            };
        }
        filter += &format!("block drop in quick on {name} {ip} all\npass out quick on {name} {ip} from (self) to any no state\n");
        for p in c.inward.iter().filter(|p| p.is_ipv4() != six) {
            filter += &format!("pass out quick on {name} {ip} from {p} to any flags any keep state\n");
        }
        filter += &format!("block drop out quick on {name} {ip} all\n");
    }
    nat + &filter
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text() {
        let p = |s: &str| s.parse::<Prefix>().unwrap();
        let forward = vec![Forward { to: p("0.0.0.0/0"), masquerade: true }, Forward { to: p("192.168.1.0/24"), masquerade: false }];
        let c = NetConf { forward, inward: vec![p("192.168.1.0/24")], ..Default::default() };
        let nics = [Nic { name: "en0".into(), near: vec![p("192.168.1.0/24"), p("203.0.113.0/24")], global: None }];
        let s = rules("utun7", &c, &nics);
        assert!(s.starts_with("nat on en0 inet all tagged wwg-utun7 -> (en0:0)\n") && !s.contains("nat on en0 inet6"));
        let at = |x: &str| s.find(x).unwrap_or_else(|| panic!("缺少 {x}：\n{s}"));
        // 列出的内网放行，其余的内网和直连的公网网段都不放行
        let lan = at("pass in quick on utun7 inet from any to 192.168.1.0/24 flags any keep state");
        let deny = at("block drop in quick on utun7 inet from any to 192.168.0.0/16");
        let near = at("block drop in quick on utun7 inet from any to 203.0.113.0/24");
        let all = at("pass in quick on utun7 inet from any to 0.0.0.0/0 flags any tag wwg-utun7 keep state");
        assert!(lan < deny && deny < all && near < all && all < at("block drop in quick on utun7 inet all"));
        assert!(at("from 192.168.1.0/24 to any") < at("block drop out quick on utun7 inet all"));
        assert!(at("block drop in quick on utun7 inet6 all") > 0);
        assert_eq!(rules("utun7", &NetConf::default(), &nics), "");
    }
}
