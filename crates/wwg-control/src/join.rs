//! 加入码：`wwg1-` 加上一段 Base32。里面有控制器的身份和地址，以及首次联系所用的密钥。
use crate::codec::{B32, serde_text};
use crate::msg::Carrier;
use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;
use wwg_crypto::{Key, NetworkId, NodeId, hash};

const HEAD: &str = "wwg1-";
/// 正常的加入码不到 400 个字符；最多 255 个域名地址也只有 10 万多。
const LONGEST: usize = 120_000;

/// 控制器的地址，可以是域名。写作 `udp://主机:端口`。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Address {
    pub carrier: Carrier,
    pub host: Host,
    pub port: u16,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Host {
    Ip(IpAddr),
    Name(String),
}

/// 域名是否可用。写进加入码的内容会显示在终端上，也会交给系统解析，不能含有别的字符。
pub(crate) fn domain(s: &str) -> bool {
    let label = |l: &str| (1..=63).contains(&l.len()) && l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_');
    s.len() <= 253 && s.split('.').all(label)
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.host {
            Host::Ip(IpAddr::V6(a)) => write!(f, "{}://[{a}]:{}", self.carrier, self.port),
            Host::Ip(a) => write!(f, "{}://{a}:{}", self.carrier, self.port),
            Host::Name(a) => write!(f, "{}://{a}:{}", self.carrier, self.port),
        }
    }
}
impl FromStr for Address {
    type Err = String;
    /// 省略 `udp://` 时按 UDP 算。
    fn from_str(s: &str) -> Result<Self, String> {
        let bad = || format!("地址应写成“udp://主机:端口”：{s}");
        let (carrier, rest) = s.split_once("://").map_or(Ok((Carrier::Udp, s)), |(c, r)| c.parse().map(|c| (c, r)))?;
        let (host, port) = rest.rsplit_once(':').ok_or_else(bad)?;
        let port = port.parse().ok().filter(|p| *p != 0).ok_or_else(bad)?;
        let host = if let Some(v6) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
            Host::Ip(IpAddr::V6(v6.parse().map_err(|_| bad())?))
        } else if let Ok(v4) = host.parse() {
            Host::Ip(IpAddr::V4(v4))
        } else if domain(host) {
            Host::Name(host.to_ascii_lowercase())
        } else {
            return Err(bad());
        };
        Ok(Address { carrier, host, port })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JoinCode {
    /// 控制器的 NodeID。
    pub control: NodeId,
    pub net: NetworkId,
    /// 加入密钥，在首次握手里充当 NOK。
    pub key: Key,
    /// 有效期，Unix 分钟；0 为不限。
    pub expires: u32,
    /// 控制器的地址，最多 255 个，承载只能是 UDP、TCP 或 TLS。
    pub addrs: Vec<Address>,
}
serde_text!(Address, JoinCode);

impl JoinCode {
    /// 按本机时间判断是否过期；真正的判断由控制器做。
    pub fn expired(&self, now: u64) -> bool {
        self.expires != 0 && now >= self.expires as u64 * 60
    }
}
impl fmt::Display for JoinCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut b = vec![1];
        b.extend(self.control.0);
        b.extend(self.net.0);
        b.extend(self.key.0);
        b.extend(self.expires.to_be_bytes());
        // 多出的和写不进加入码的地址略去，否则整张码都解不开
        let fits = |a: &&Address| a.carrier.code().is_some() && !matches!(&a.host, Host::Name(n) if n.len() > 255);
        let addrs: Vec<_> = self.addrs.iter().filter(fits).take(255).collect();
        b.push(addrs.len() as u8);
        for a in addrs {
            b.extend(a.carrier.code());
            match &a.host {
                Host::Ip(IpAddr::V4(x)) => {
                    b.push(4);
                    b.extend(x.octets());
                }
                Host::Ip(IpAddr::V6(x)) => {
                    b.push(6);
                    b.extend(x.octets());
                }
                Host::Name(n) => {
                    b.extend([0, n.len() as u8]);
                    b.extend(n.bytes());
                }
            }
            b.extend(a.port.to_be_bytes());
        }
        b.extend(&hash(&[&b])[..4]);
        write!(f, "{HEAD}{}", B32.encode(&b))
    }
}
impl FromStr for JoinCode {
    type Err = String;
    /// 大小写、空白、换行和多余的短横线都不影响：加入码常常是从聊天窗口或邮件里复制来的。
    fn from_str(s: &str) -> Result<Self, String> {
        if s.len() > LONGEST {
            return Err("内容太长，不是加入码".into());
        }
        let junk = |c: &char| c.is_whitespace() || c.is_control() || matches!(c, '-' | '\u{200b}'..='\u{200f}' | '\u{2060}' | '\u{feff}');
        let s: String = s.chars().filter(|c| !junk(c)).map(|c| c.to_ascii_lowercase()).collect();
        let body = match s.strip_prefix("wwg1") {
            Some(b) => b,
            None if s.starts_with("wwg") => return Err("加入码的版本不受支持，请升级本程序".into()),
            None => return Err("这不是加入码：应以 wwg1- 开头".into()),
        };
        if let Some(c) = body.chars().find(|c| !B32.has(*c)) {
            return Err(format!("加入码里有无效字符“{}”", c.escape_default()));
        }
        let torn = || "加入码不完整或有错字，请重新复制".to_string();
        let b = B32.decode(body).ok_or_else(torn)?;
        let (b, sum) = b.split_at_checked(b.len().wrapping_sub(4)).ok_or_else(torn)?;
        if hash(&[b])[..4] != *sum {
            return Err(torn());
        }
        // 校验通过说明没有抄错；此后解不开只可能是格式更新了
        let new = || "加入码的格式较新，请升级本程序".to_string();
        let mut r = b;
        if take(&mut r).ok_or_else(new)? != [1] {
            return Err(new());
        }
        Self::fields(&mut r).filter(|_| r.is_empty()).ok_or_else(new)
    }
}
impl JoinCode {
    fn fields(r: &mut &[u8]) -> Option<JoinCode> {
        let (control, net, key) = (NodeId(take(r)?), NetworkId(take(r)?), Key(take(r)?));
        let expires = u32::from_be_bytes(take(r)?);
        let [n] = take(r)?;
        let mut addrs = vec![];
        for _ in 0..n {
            let [carrier, family] = take(r)?;
            let host = match family {
                4 => Host::Ip(IpAddr::from(take::<4>(r)?)),
                6 => Host::Ip(IpAddr::from(take::<16>(r)?)),
                0 => {
                    let [n] = take(r)?;
                    let (name, rest) = r.split_at_checked(n as usize)?;
                    *r = rest;
                    Host::Name(std::str::from_utf8(name).ok().filter(|n| domain(n))?.into())
                }
                _ => return None,
            };
            addrs.push(Address { carrier: Carrier::from_code(carrier)?, host, port: u16::from_be_bytes(take(r)?) });
        }
        Some(JoinCode { control, net, key, expires, addrs })
    }
}
fn take<const N: usize>(r: &mut &[u8]) -> Option<[u8; N]> {
    let (a, rest) = r.split_first_chunk()?;
    *r = rest;
    Some(*a)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wwg_base::Rng;

    fn sample() -> JoinCode {
        let addrs = ["udp://203.0.113.5:4433", "tcp://[2001:db8::1]:80", "tls://Ctl.Example.com:443"];
        JoinCode {
            control: NodeId([7; 32]),
            net: NetworkId([9; 16]),
            key: Key([3; 32]),
            expires: 29_000_000,
            addrs: addrs.iter().map(|a| a.parse().unwrap()).collect(),
        }
    }
    #[test]
    fn layout_is_fixed() {
        let mut c = sample();
        c.addrs.truncate(1);
        let raw = B32.decode(&c.to_string()[5..]).unwrap();
        assert_eq!(raw.len(), 1 + 32 + 16 + 32 + 4 + 1 + (1 + 1 + 4 + 2) + 4);
        assert_eq!((raw[0], raw[85], &raw[86..94]), (1, 1, &[0, 4, 203, 0, 113, 5, 0x11, 0x51][..]));
        assert_eq!(raw[81..85], 29_000_000u32.to_be_bytes());
    }
    #[test]
    fn tolerant_parse() {
        let c = sample();
        let s = c.to_string();
        assert!(s.starts_with("wwg1-") && s[5..].bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()));
        assert_eq!(s.parse(), Ok(c.clone()));
        let messy: String = s.chars().enumerate().flat_map(|(i, c)| [Some(c), (i % 40 == 9).then_some('\n')]).flatten().collect();
        for v in [s.to_uppercase(), messy, format!("\u{feff}  {}\u{200b}\r\n", s.replace("wwg1-", "WWG1 - "))] {
            assert_eq!(v.parse(), Ok(c.clone()));
        }
        assert_eq!(serde_json::from_str::<JoinCode>(&serde_json::to_string(&c).unwrap()).unwrap(), c);
        assert!(!format!("{c:?}").contains("3, 3"));
    }
    #[test]
    fn clear_errors() {
        let s = sample().to_string();
        let err = |s: &str| s.parse::<JoinCode>().unwrap_err();
        assert!(err("").contains("wwg1-") && err("hello").contains("wwg1-"));
        assert!(err(&s.replace("wwg1", "wwg2")).contains("升级"));
        assert!(err(&format!("{s}！")).contains("无效字符"));
        assert!(err(&s.replacen('-', "-0", 1)).contains("无效字符“0”"));
        assert!(err("wwg1-").contains("不完整") && err("wwg1-aa").contains("不完整"));
        // 去掉任何长度的尾部、改动任何一个字符，都要能发现
        for i in 5..s.len() {
            assert!(err(&s[..i]).contains("不完整"));
            let other = if s.as_bytes()[i] == b'a' { "b" } else { "a" };
            assert!(err(&[&s[..i], other, &s[i + 1..]].concat()).contains("不完整"));
        }
        // 校验正确而内容不认识，说明格式更新了
        let sealed = |mut b: Vec<u8>| {
            b.extend(&hash(&[&b])[..4]);
            format!("wwg1-{}", B32.encode(&b))
        };
        let raw = B32.decode(&s[5..]).unwrap();
        let raw = &raw[..raw.len() - 4];
        assert!(sealed(raw.to_vec()).parse::<JoinCode>().is_ok());
        assert!(err(&sealed([raw, &[0]].concat())).contains("较新"));
        assert!(err(&sealed([&[2], &raw[1..]].concat())).contains("较新"));
        assert!(err(&sealed(vec![])).contains("较新"));
        for (at, v) in [(86, 9), (87, 5)] {
            let mut b = raw.to_vec();
            b[at] = v;
            assert!(err(&sealed(b)).contains("较新"));
        }
    }
    #[test]
    fn expiry() {
        let mut c = sample();
        assert!(!c.expired(29_000_000 * 60 - 1) && c.expired(29_000_000 * 60));
        c.expires = 0;
        assert!(!c.expired(u64::MAX));
    }
    #[test]
    fn many_addresses() {
        let mut c = sample();
        let long = format!("{}.example", vec!["x".repeat(60); 4].join("."));
        c.addrs = vec![Address { carrier: Carrier::Tls, host: Host::Name(long), port: 1 }; 300];
        c.addrs.insert(0, Address { carrier: Carrier::Raw, host: Host::Ip([1, 1, 1, 1].into()), port: 1 });
        assert_eq!(c.to_string().parse::<JoinCode>().unwrap().addrs, c.addrs[1..256]);
    }
    #[test]
    fn addresses() {
        assert_eq!("example.com:80".parse::<Address>().unwrap().to_string(), "udp://example.com:80");
        assert_eq!("tls://[::1]:80".parse::<Address>().unwrap().to_string(), "tls://[::1]:80");
        for bad in ["", "a", "a:", "a:0", "a:65536", ":80", "::1:80", "x://a:1", "a b:1", "a..b:1", "\u{1b}[31m:1", "[a]:1"] {
            assert!(bad.parse::<Address>().is_err(), "{bad}");
        }
    }
    #[test]
    fn random_input() {
        let mut rng = Rng(1);
        let good = sample().to_string();
        for _ in 0..30_000 {
            let n = rng.below(200) as usize;
            let junk: Vec<u8> = (0..n).map(|_| rng.next() as u8).collect();
            let _ = String::from_utf8_lossy(&junk).parse::<JoinCode>();
            // 校验正确、内容随机
            let mut b = if rng.below(2) == 0 { [&[1][..], &junk].concat() } else { B32.decode(&good[5..]).unwrap()[..86 + rng.below(40) as usize].to_vec() };
            for _ in 0..rng.below(4) {
                let i = rng.below(b.len() as u64) as usize;
                b[i] = rng.next() as u8;
            }
            b.extend(&hash(&[&b])[..4]);
            let s = format!("wwg1-{}", B32.encode(&b));
            if let Ok(c) = s.parse::<JoinCode>() {
                assert_eq!(c.to_string(), s);
            }
            let _ = String::from_utf8_lossy(&junk).parse::<Address>();
        }
    }
}
