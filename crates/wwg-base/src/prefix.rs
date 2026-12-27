use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// 网段，主机位一律为零。
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Prefix {
    pub addr: IpAddr,
    pub len: u8,
}

fn bits(a: IpAddr) -> (u128, u8) {
    match a {
        IpAddr::V4(x) => ((x.to_bits() as u128) << 96, 32),
        IpAddr::V6(x) => (x.to_bits(), 128),
    }
}
fn mask(len: u8) -> u128 {
    if len == 0 { 0 } else { u128::MAX << (128 - len as u32) }
}

/// 公网上不会出现的目的地址：私网、运营商内网、链路本地（含云主机的元数据地址）、组播、保留。
/// 出口只向除此以外的地址转发，来源也不能是这些。留给文档用的 IPv4 网段不在内，测试用得着。
pub const NOT_PUBLIC: [Prefix; 17] = [
    Prefix::v4([0, 0, 0, 0], 8),
    Prefix::v4([10, 0, 0, 0], 8),
    Prefix::v4([100, 64, 0, 0], 10),
    Prefix::v4([127, 0, 0, 0], 8),
    Prefix::v4([169, 254, 0, 0], 16),
    Prefix::v4([172, 16, 0, 0], 12),
    Prefix::v4([192, 0, 0, 0], 24),
    Prefix::v4([192, 168, 0, 0], 16),
    Prefix::v4([198, 18, 0, 0], 15),
    Prefix::v4([224, 0, 0, 0], 3),
    // 形式上是公网地址，实际只对云主机自己开放：Azure 从这里给出主机的配置和证书。
    Prefix::v4([168, 63, 129, 16], 32),
    // IPv6 的公网单播地址都在 2000::/3 里。
    Prefix::v6([0, 0], 3),
    Prefix::v6([0x4000, 0], 2),
    Prefix::v6([0x8000, 0], 1),
    // 6to4 和 Teredo 里藏着一个 IPv4 地址，后者的在末尾，看不出来。
    Prefix::v6([0x2002, 0], 16),
    Prefix::v6([0x2001, 0], 32),
    Prefix::v6([0x2001, 0xdb8], 32),
];
/// 是不是公网上的单播地址，见 [`NOT_PUBLIC`]。
pub fn is_public(a: IpAddr) -> bool {
    !NOT_PUBLIC.iter().any(|p| p.contains(a))
}

impl Prefix {
    /// 供常量使用；主机位必须已经是零。
    pub const fn v4(a: [u8; 4], len: u8) -> Prefix {
        Prefix { addr: IpAddr::V4(Ipv4Addr::new(a[0], a[1], a[2], a[3])), len }
    }
    /// 供常量使用：前 32 位；主机位必须已经是零。
    pub const fn v6(a: [u16; 2], len: u8) -> Prefix {
        Prefix { addr: IpAddr::V6(Ipv6Addr::new(a[0], a[1], 0, 0, 0, 0, 0, 0)), len }
    }
    /// 主机位清零；len 过大时按最大值算。
    pub fn new(addr: IpAddr, len: u8) -> Prefix {
        let (b, max) = bits(addr);
        let len = len.min(max);
        let b = b & mask(len);
        let addr = match addr {
            IpAddr::V4(_) => IpAddr::V4(((b >> 96) as u32).into()),
            IpAddr::V6(_) => IpAddr::V6(b.into()),
        };
        Prefix { addr, len }
    }
    pub fn host(addr: IpAddr) -> Prefix {
        Prefix::new(addr, 128)
    }
    pub fn contains(&self, a: IpAddr) -> bool {
        self.addr.is_ipv4() == a.is_ipv4() && (bits(a).0 ^ bits(self.addr).0) & mask(self.len) == 0
    }
    /// self 是否完全包含 other。
    pub fn covers(&self, other: &Prefix) -> bool {
        self.len <= other.len && self.contains(other.addr)
    }
    pub fn overlaps(&self, other: &Prefix) -> bool {
        self.covers(other) || other.covers(self)
    }
    pub fn is_default(&self) -> bool {
        self.len == 0
    }
    pub fn is_ipv4(&self) -> bool {
        self.addr.is_ipv4()
    }
}
impl fmt::Display for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}
impl fmt::Debug for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self}")
    }
}
impl FromStr for Prefix {
    type Err = String;
    /// 接受 "10.0.0.0/8" 和单个地址；主机位不为零时清零。
    fn from_str(s: &str) -> Result<Self, String> {
        let bad = || format!("不是合法的网段：{s}");
        let (a, l) = s.split_once('/').map_or((s, None), |(a, l)| (a, Some(l)));
        let addr: IpAddr = a.trim().parse().map_err(|_| bad())?;
        let max = bits(addr).1;
        let len = l.map_or(Ok(max), |l| l.trim().parse::<u8>()).map_err(|_| bad())?;
        if len > max {
            return Err(bad());
        }
        Ok(Prefix::new(addr, len))
    }
}
#[cfg(feature = "serde")]
impl serde::Serialize for Prefix {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}
#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for Prefix {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = <std::borrow::Cow<'de, str>>::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parse_and_match() {
        let p: Prefix = "10.1.2.3/8".parse().unwrap();
        assert_eq!(p.to_string(), "10.0.0.0/8");
        assert!(p.contains("10.255.0.1".parse().unwrap()) && !p.contains("11.0.0.1".parse().unwrap()));
        assert!(!p.contains("::a00:1".parse().unwrap()));
        let all: Prefix = "0.0.0.0/0".parse().unwrap();
        assert!(all.covers(&p) && !p.covers(&all) && p.overlaps(&all));
        let six: Prefix = "fd00:1::5/32".parse().unwrap();
        assert_eq!(six.to_string(), "fd00:1::/32");
        assert!("10.0.0.0/33".parse::<Prefix>().is_err() && "x/8".parse::<Prefix>().is_err());
        assert_eq!("1.2.3.4".parse::<Prefix>().unwrap().len, 32);
    }
    #[test]
    fn public_or_not() {
        for a in ["8.8.8.8", "1.1.1.1", "172.32.0.1", "100.128.0.1", "198.51.100.1", "2606:4700::1", "2a00::1", "2001:4860::8888"] {
            assert!(is_public(a.parse().unwrap()), "{a}");
        }
        for a in ["10.0.0.1", "192.168.1.1", "169.254.169.254", "100.100.100.200", "127.0.0.1", "0.0.0.0", "255.255.255.255", "239.1.1.1"] {
            assert!(!is_public(a.parse().unwrap()), "{a}");
        }
        for a in ["::", "::1", "::ffff:10.0.0.1", "64:ff9b::a00:1", "fd00::1", "fe80::1", "ff02::1", "2002:a00:1::1"] {
            assert!(!is_public(a.parse().unwrap()), "{a}");
        }
        assert!(NOT_PUBLIC.iter().all(|p| Prefix::new(p.addr, p.len) == *p), "主机位应为零");
    }
}
