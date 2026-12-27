//! DNS 设置，写进系统的动态配置（scutil）。它优先于各网卡自己的设置，又不改动它们。
use crate::NetConf;

/// 要写入的键和它的内容。
pub fn wanted(name: &str, c: &NetConf) -> Vec<(String, String)> {
    // 域名来自控制器，会写进脚本。
    let ok = |d: &&String| !d.is_empty() && d.bytes().all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c)) && !d.starts_with('-');
    let pick = |l: &[String]| l.iter().filter(ok).cloned().collect::<Vec<_>>().join(" ");
    let (search, split) = (pick(&c.search), pick(&c.split));
    // 本来只交出这些域名时，全都不合法也不能变成交出全部。
    let all = c.exit.is_some() || c.whole || c.search.is_empty() && c.split.is_empty();
    let ips: Vec<String> = c.dns.iter().map(|a| a.to_string()).collect();
    let set = |what: &str, domains: &str, quiet: u8| {
        let key = format!("State:/Network/Service/wwg-{name}{what}/DNS");
        let body = format!(
            "d.init\nd.add ServerAddresses * {}\nd.add SupplementalMatchDomains * {domains}\nd.add SupplementalMatchDomainsNoSearch # {quiet}\nset {key}\n",
            ips.join(" ")
        );
        (key, body)
    };
    let mut out = vec![];
    if ips.is_empty() {
        return out;
    }
    // 交给我们的域名默认也会成为搜索域，因此两种分开写。空字符串匹配所有域名。
    if !search.is_empty() {
        out.push(set("-search", &search, 0));
    }
    if all || !split.is_empty() {
        out.push(set("", if all { "\"\"" } else { &split }, 1));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scripts() {
        let list = |s: &[&str]| s.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let c = NetConf {
            dns: vec!["100.64.0.1".parse().unwrap()],
            search: list(&["wwg.internal", "x\nset evil"]),
            split: list(&["corp.example"]),
            ..Default::default()
        };
        let got = wanted("utun7", &c);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].0, "State:/Network/Service/wwg-utun7-search/DNS");
        assert!(got[0].1.contains("Domains * wwg.internal\n") && got[0].1.contains("# 0\n") && !got[0].1.contains("evil"));
        assert!(got[1].1.contains("ServerAddresses * 100.64.0.1\n") && got[1].1.contains("Domains * corp.example\n"));
        assert!(wanted("utun7", &NetConf { whole: true, ..c.clone() })[1].1.contains("Domains * \"\"\n"));
        // 只该交出一部分，却都不合法
        assert!(wanted("utun7", &NetConf { search: list(&["a b"]), split: vec![], ..c.clone() }).is_empty());
        assert!(wanted("utun7", &NetConf { dns: vec![], ..c }).is_empty());
    }
}
