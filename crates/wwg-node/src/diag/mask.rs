//! 把诊断资料里的地址和名称换成别的。同一个总是换成同一个，所以仍然看得出哪些是一回事。
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddrV4};
use wwg_base::is_public;
use wwg_control::bundle::Hide;

/// 看起来像域名，其实是文件名、服务名。
const FILES: [&str; 14] = ["service", "socket", "slice", "scope", "target", "timer", "conf", "json", "jsonl", "log", "txt", "rs", "so", "sock"];

pub struct Mask {
    hide: Hide,
    /// 网络自己的域名后缀，只有 `All` 才换掉它下面的设备名。
    own: String,
    /// 设备的名称，全是小写。
    names: HashSet<String>,
    ips: HashMap<IpAddr, IpAddr>,
    words: HashMap<String, String>,
}
impl Mask {
    pub fn new(hide: Hide, own: &str, names: impl IntoIterator<Item = String>) -> Mask {
        let names = names.into_iter().map(|n| n.to_lowercase()).filter(|n| !n.is_empty() && n != "localhost").collect();
        Mask { hide, own: own.trim_matches('.').to_lowercase(), names, ips: HashMap::new(), words: HashMap::new() }
    }
    fn ip(&mut self, a: IpAddr) -> IpAddr {
        let public = is_public(a);
        if !public && (self.hide != Hide::All || a.is_unspecified() || a.is_loopback() || a.is_multicast() || a == Ipv4Addr::BROADCAST) {
            return a;
        }
        // 公网的换成 198.18.0.0/16、2001:db8::/33，内网的换成 198.19.0.0/16、2001:db8:8000::/33，都是保留给测试和文档的。
        let n = self.ips.len() as u32 + 1;
        *self.ips.entry(a).or_insert_with(|| match a {
            IpAddr::V4(_) => Ipv4Addr::from_bits(0xc612_0000 | (!public as u32) << 16 | n & 0xffff).into(),
            IpAddr::V6(_) => Ipv6Addr::from_bits(0x2001_0db8 << 96 | (!public as u128) << 95 | n as u128).into(),
        })
    }
    fn alias(&mut self, w: &str, kind: &str, tail: &str) -> String {
        let n = self.words.len() + 1;
        self.words.entry(w.to_lowercase()).or_insert_with(|| format!("{kind}-{n}{tail}")).clone()
    }
    /// 不是地址的一段：网卡地址、域名、设备名。不用换时返回空。
    fn name(&mut self, w: &str) -> Option<String> {
        let (low, all) = (w.to_lowercase(), self.hide == Hide::All);
        let mac = low.len() == 17 && low.split(':').count() == 6 && low.split(':').all(|x| x.len() == 2 && x.bytes().all(|b| b.is_ascii_hexdigit()));
        if mac {
            return (all && low != "00:00:00:00:00:00" && low != "ff:ff:ff:ff:ff:ff").then(|| self.alias(&low, "mac", ""));
        }
        if self.names.contains(&low) {
            return all.then(|| self.alias(&low, "device", ""));
        }
        let (rest, last) = low.rsplit_once('.')?;
        let label = |l: &str| !l.is_empty() && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if last.len() < 2
            || !(last.starts_with("xn--") || last.bytes().all(|b| b.is_ascii_alphabetic()))
            || !rest.split('.').all(label)
            || FILES.contains(&last)
        {
            return None;
        }
        if !self.own.is_empty()
            && let Some(sub) = low.strip_suffix(&self.own).and_then(|x| if x.is_empty() { Some(x) } else { x.strip_suffix('.') })
        {
            return (all && !sub.is_empty()).then(|| [self.alias(sub, "device", ""), self.own.clone()].join("."));
        }
        Some(self.alias(&low, "domain", ".example"))
    }
    fn word(&mut self, w: &str, out: &mut String) {
        if let Ok(a) = w.parse() {
            out.push_str(&self.ip(a).to_string());
        } else if let Ok(a) = w.parse::<SocketAddrV4>() {
            out.push_str(&format!("{}:{}", self.ip((*a.ip()).into()), a.port()));
        } else if let Some((a, b)) = w.split_once('-').filter(|(a, b)| a.parse::<IpAddr>().is_ok() && b.parse::<IpAddr>().is_ok()) {
            // nft 写的地址范围
            self.word(a, out);
            out.push('-');
            self.word(b, out);
        } else if let Some(x) = self.name(w) {
            out.push_str(&x);
        } else if let Some((a, port)) = w.rsplit_once(':').filter(|x| !x.0.contains(':') && x.1.bytes().all(|b| b.is_ascii_digit()))
            && let Some(x) = self.name(a)
        {
            out.push_str(&format!("{x}:{port}"));
        } else {
            out.push_str(w);
        }
    }
    pub fn text(&mut self, s: &str) -> String {
        if self.hide == Hide::Nothing {
            return s.into();
        }
        let mut out = String::with_capacity(s.len());
        let part = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '-' | '_');
        let mut left = s;
        while !left.is_empty() {
            let n = left.find(part).unwrap_or(left.len());
            out.push_str(&left[..n]);
            left = &left[n..];
            let n = left.find(|c| !part(c)).unwrap_or(left.len());
            let w = &left[..n];
            left = &left[n..];
            // 句末的标点不是它的一部分；`::` 开头或结尾的是地址。
            let mut end = w.trim_end_matches('.');
            if end.ends_with(':') && !end.ends_with("::") {
                end = &end[..end.len() - 1];
            }
            self.word(end, &mut out);
            out.push_str(&w[end.len()..]);
        }
        out
    }
    pub fn json(&mut self, v: &mut Value) {
        match v {
            _ if self.hide == Hide::Nothing => {}
            Value::String(s) => *s = self.text(s),
            Value::Array(a) => a.iter_mut().for_each(|v| self.json(v)),
            Value::Object(o) => {
                *o = std::mem::take(o)
                    .into_iter()
                    .map(|(k, mut v)| {
                        self.json(&mut v);
                        (self.text(&k), v)
                    })
                    .collect()
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const TEXT: &str = "连接 93.184.215.14:443，经 [2606:4700::1111]:7000；内网 10.0.0.0/8、fd00::5%wwg0，本机 127.0.0.1、::1。
default via 93.184.215.14 dev eth0 src 192.168.1.5 lladdr 52:54:00:AB:cd:01
www.corp-site.com:8443 与 WWW.corp-site.com. 是同一个；nas.wwg.internal、NAS 是设备，wwg.internal 是网络；wwg.service、1.2.3 不是域名。
ip saddr { 1.1.1.1-1.1.1.9, 2606:4700::1111 } 6.8.0-45-generic 12:30:05";

    #[test]
    fn hides_what_was_asked() {
        let of = |hide| Mask::new(hide, "wwg.internal.", ["Nas".into(), "localhost".into()]).text(TEXT);
        assert_eq!(of(Hide::Nothing), TEXT);
        let public = "连接 198.18.0.1:443，经 [2001:db8::2]:7000；内网 10.0.0.0/8、fd00::5%wwg0，本机 127.0.0.1、::1。
default via 198.18.0.1 dev eth0 src 192.168.1.5 lladdr 52:54:00:AB:cd:01
domain-1.example:8443 与 domain-1.example. 是同一个；nas.wwg.internal、NAS 是设备，wwg.internal 是网络；wwg.service、1.2.3 不是域名。
ip saddr { 198.18.0.3-198.18.0.4, 2001:db8::2 } 6.8.0-45-generic 12:30:05";
        assert_eq!(of(Hide::Public), public);
        let all = "连接 198.18.0.1:443，经 [2001:db8::2]:7000；内网 198.19.0.3/8、2001:db8:8000::4%wwg0，本机 127.0.0.1、::1。
default via 198.18.0.1 dev eth0 src 198.19.0.5 lladdr mac-1
domain-2.example:8443 与 domain-2.example. 是同一个；device-3.wwg.internal、device-3 是设备，wwg.internal 是网络；wwg.service、1.2.3 不是域名。
ip saddr { 198.18.0.6-198.18.0.7, 2001:db8::2 } 6.8.0-45-generic 12:30:05";
        assert_eq!(of(Hide::All), all);
    }
    /// 键也要换；换行这样的转义不会粘在地址前面。
    #[test]
    fn json_is_walked() {
        let mut v = json!({ "93.184.215.14": ["a\n93.184.215.14", 5, null], "me": { "at": "93.184.215.14:1" } });
        Mask::new(Hide::Public, "", []).json(&mut v);
        assert_eq!(v, json!({ "198.18.0.1": ["a\n198.18.0.1", 5, null], "me": { "at": "198.18.0.1:1" } }));
    }
}
