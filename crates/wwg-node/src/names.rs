//! 设备自己的域名解析。用了控制台时，系统把查询交给本程序：设备域名和自定义区域就地回答，其余按域名分给各个服务器。
//!
//! 系统看到的服务器是地址段里一个不属于任何成员的地址（[`Book::at`]）。发往它的查询一进虚拟网卡就被截下：
//! 不占端口，与本机已有的 DNS 服务不冲突，没有查询时什么也不做。
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use wwg_base::Prefix;
use wwg_control::view::{RecordType, Zone};

pub const A: u16 = 1;
pub const CNAME: u16 = 5;
const PTR: u16 = 12;
pub const AAAA: u16 = 28;
const ANY: u16 = 255;
/// 设备域名的有效期，秒。成员的地址很少变，但改名、移除之后不应当还能查到很久。
const TTL: u32 = 60;
/// 别名最多跟着走这么多步。
const HOPS: usize = 8;

/// 一条资源记录：所有者、类型、有效期、内容。
#[derive(Clone, Debug, PartialEq)]
pub struct Record {
    pub name: String,
    pub kind: u16,
    pub ttl: u32,
    pub data: Vec<u8>,
}
impl Record {
    fn ip(name: &str, ttl: u32, a: IpAddr) -> Record {
        let (kind, data) = match a {
            IpAddr::V4(a) => (A, a.octets().to_vec()),
            IpAddr::V6(a) => (AAAA, a.octets().to_vec()),
        };
        Record { name: name.into(), kind, ttl, data }
    }
    pub fn addr(&self) -> Option<IpAddr> {
        match self.kind {
            A => Some(Ipv4Addr::from(<[u8; 4]>::try_from(&self.data[..]).ok()?).into()),
            AAAA => Some(Ipv6Addr::from(<[u8; 16]>::try_from(&self.data[..]).ok()?).into()),
            _ => None,
        }
    }
}

/// 经别的成员才能到达的域名：由它解析，解析出来的地址也经它去。
#[derive(Clone, Debug, PartialEq)]
pub struct Far {
    /// 控制台里的编号。
    pub id: String,
    /// `*.` 开头的包括全部下级。
    pub domains: Vec<String>,
    pub servers: Vec<SocketAddr>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Book {
    /// 系统把查询发到这里。
    pub at: Option<IpAddr>,
    /// 设备域名的后缀，和各设备的地址。
    pub domain: String,
    pub hosts: HashMap<String, Vec<IpAddr>>,
    /// 附加的域名标签，几台设备可以共用一个；开头可以是 `*.`。与设备同名时以设备为准。
    pub labels: Vec<(String, Vec<IpAddr>)>,
    /// 成员的地址都在这些网段里，查它们属于谁时就地回答。
    pub pools: Vec<Prefix>,
    pub zones: Vec<Zone>,
    pub far: Vec<Far>,
    /// 这些域名及其下级问哪些服务器。
    pub servers: Vec<(String, Vec<SocketAddr>)>,
    /// 其余的问谁；空为系统原来的服务器。
    pub rest: Vec<SocketAddr>,
}

/// 到哪里去找答案。
#[derive(Debug, PartialEq)]
pub enum Answer {
    /// 就地回答：应答码和记录。
    Here(u8, Vec<Record>),
    /// 问这些服务器；空为系统原来的。
    Ask(Vec<SocketAddr>),
    /// 经某个成员才能到达的域名，结果要先用来设置路由。
    Far(String, Vec<SocketAddr>),
    /// 别名指到了外面：前几步的记录，和还要问的域名、问的是哪里。
    Chase(Vec<Record>, String, Box<Answer>),
}
pub const NAME_ERROR: u8 = 3;

/// name 是 domain 或者它的下级。两者都是小写。
pub fn under(name: &str, domain: &str) -> bool {
    name.strip_suffix(domain).is_some_and(|x| x.is_empty() || x.ends_with('.'))
}
/// 符合一个可以用 `*.` 开头的写法。
pub fn matches(name: &str, pattern: &str) -> bool {
    match pattern.strip_prefix("*.") {
        Some(d) => name != d && under(name, d),
        None => name == pattern,
    }
}

impl Book {
    /// 系统应当把哪些域名的查询交给本程序。
    pub fn domains(&self) -> Vec<String> {
        let far = self.far.iter().flat_map(|f| &f.domains).map(|d| d.strip_prefix("*.").unwrap_or(d));
        let own = [&self.domain[..]].into_iter().chain(self.zones.iter().map(|z| &z.domain[..])).chain(self.servers.iter().map(|s| &s.0[..]));
        let mut all: Vec<String> = own.chain(far).filter(|d| !d.is_empty()).map(str::to_string).chain(self.pools.iter().flat_map(reverse)).collect();
        all.sort();
        all.dedup();
        all
    }
    pub fn find(&self, name: &str, kind: u16) -> Answer {
        let (mut name, mut got) = (name.to_string(), vec![]);
        for _ in 0..HOPS {
            if let Some(f) = self.far.iter().find(|f| f.domains.iter().any(|d| matches(&name, d))) {
                let to = Answer::Far(f.id.clone(), f.servers.clone());
                return if got.is_empty() { to } else { Answer::Chase(got, name, to.into()) };
            }
            let Some((code, mut list)) = self.local(&name, kind) else {
                let to = Answer::Ask(self.upstream(&name));
                return if got.is_empty() { to } else { Answer::Chase(got, name, to.into()) };
            };
            let next = list.iter().find(|r| r.kind == CNAME && kind != CNAME && kind != ANY).and_then(|r| dotted(&r.data, 0));
            got.append(&mut list);
            match next {
                Some((n, _)) => name = n,
                // 别名本身存在，它指向的不存在时也照样把别名告诉对方。
                None => return Answer::Here(code, got),
            }
        }
        Answer::Here(2, vec![])
    }
    fn upstream(&self, name: &str) -> Vec<SocketAddr> {
        let best = self.servers.iter().filter(|s| under(name, &s.0)).max_by_key(|s| s.0.len());
        best.map_or(&self.rest, |s| &s.1).clone()
    }
    /// 归本机回答的：应答码和记录。不归本机时为空。
    fn local(&self, name: &str, kind: u16) -> Option<(u8, Vec<Record>)> {
        let want = |r: &Record| kind == ANY || r.kind == kind;
        if let Some(a) = address(name) {
            if !self.pools.iter().any(|p| p.contains(a)) {
                return None;
            }
            let host = self.hosts.iter().find(|h| h.1.contains(&a));
            let Some((host, _)) = host.filter(|_| !self.domain.is_empty()) else { return Some((NAME_ERROR, vec![])) };
            let r = Record { name: name.into(), kind: PTR, ttl: TTL, data: encode(&format!("{host}.{}", self.domain)) };
            return Some((0, vec![r].into_iter().filter(want).collect()));
        }
        // 成员网段的反向区域本身，例如有人来问它归谁管。
        if name.ends_with(".arpa") && self.pools.iter().flat_map(reverse).any(|z| under(name, &z)) {
            return Some((0, vec![]));
        }
        // 自定义区域可以比设备域名更具体，也可以更宽，都以更具体的为准。
        let zone = self.zones.iter().filter(|z| under(name, &z.domain)).max_by_key(|z| z.domain.len());
        let own = !self.domain.is_empty() && under(name, &self.domain) && zone.is_none_or(|z| z.domain.len() < self.domain.len());
        if own {
            let host = name[..name.len() - self.domain.len()].trim_end_matches('.');
            if host.is_empty() {
                return Some((0, vec![]));
            }
            let Some(list) = self.hosts.get(host) else { return Some(self.label(name, host, want)) };
            return Some((0, list.iter().map(|a| Record::ip(name, TTL, *a)).filter(want).collect()));
        }
        let zone = zone?;
        let same = |r: &&(String, RecordType, String, u32)| r.0.eq_ignore_ascii_case(name);
        let mut hits: Vec<_> = zone.records.iter().filter(same).collect();
        if hits.is_empty() {
            // 通配的，最具体的一个。
            let star = zone.records.iter().filter(|r| r.0.starts_with("*.") && matches(name, &r.0.to_ascii_lowercase()));
            let best = star.clone().map(|r| r.0.len()).max();
            hits = star.filter(|r| Some(r.0.len()) == best).collect();
        }
        if hits.is_empty() && name != zone.domain {
            return Some((NAME_ERROR, vec![]));
        }
        let all = hits.into_iter().filter_map(|(_, k, v, ttl)| match k {
            RecordType::Cname => Some(Record { name: name.into(), kind: CNAME, ttl: *ttl, data: encode(&v.trim_end_matches('.').to_ascii_lowercase()) }),
            _ => Some(Record::ip(name, *ttl, v.parse().ok()?)),
        });
        Some((0, all.filter(|r| want(r) || r.kind == CNAME).collect()))
    }
}

impl Book {
    fn label(&self, name: &str, host: &str, want: impl Fn(&Record) -> bool) -> (u8, Vec<Record>) {
        let star = self.labels.iter().filter(|l| l.0.starts_with("*.") && matches(host, &l.0)).max_by_key(|l| l.0.len());
        let Some((_, list)) = self.labels.iter().find(|l| l.0 == host).or(star) else { return (NAME_ERROR, vec![]) };
        let mut all: Vec<Record> = list.iter().map(|a| Record::ip(name, TTL, *a)).filter(want).collect();
        // 每次从不同的一台开始，程序多半用第一个。
        if all.len() > 1 {
            let n = all.len() as u64;
            all.rotate_left((wwg_base::random_u64() % n) as usize);
        }
        (0, all)
    }
}

/// 反向域名说的是哪个地址。不完整的不算。
fn address(name: &str) -> Option<IpAddr> {
    if let Some(s) = name.strip_suffix(".in-addr.arpa") {
        let mut b: Vec<u8> = s.split('.').map(|x| x.parse().ok()).collect::<Option<_>>()?;
        b.reverse();
        return Some(Ipv4Addr::from(<[u8; 4]>::try_from(b).ok()?).into());
    }
    let s = name.strip_suffix(".ip6.arpa")?;
    let mut b: Vec<u8> = s.split('.').map(|x| u8::from_str_radix(x, 16).ok().filter(|_| x.len() == 1)).collect::<Option<_>>()?;
    b.reverse();
    let b: Vec<u8> = b.chunks(2).map(|x| x[0] << 4 | x.get(1).unwrap_or(&0)).collect();
    (s.len() == 63).then_some(())?;
    Some(Ipv6Addr::from(<[u8; 16]>::try_from(b).ok()?).into())
}
/// 一个网段的反向区域。前缀不在字节边界上时，拆成几个；太多时不要，查询照旧发给原来的服务器。
fn reverse(p: &Prefix) -> Vec<String> {
    match p.addr {
        IpAddr::V4(a) => {
            let (whole, rest) = (p.len.div_ceil(8).max(1) as usize, (8 - p.len % 8) % 8);
            if rest > 4 {
                return vec![];
            }
            let mut b = a.octets();
            let one = |b: &[u8]| b[..whole].iter().rev().map(|x| format!("{x}.")).collect::<String>() + "in-addr.arpa";
            (0..1u32 << rest)
                .map(|k| {
                    b[whole - 1] = a.octets()[whole - 1] | k as u8;
                    one(&b)
                })
                .collect()
        }
        IpAddr::V6(a) => {
            let hex: Vec<char> = a.octets().iter().flat_map(|x| format!("{x:02x}").chars().collect::<Vec<_>>()).collect();
            vec![hex[..(p.len / 4) as usize].iter().rev().map(|c| format!("{c}.")).collect::<String>() + "ip6.arpa"]
        }
    }
}

// ---------------------------------------------------------------- 报文

/// 写成报文里的样子。
pub fn encode(name: &str) -> Vec<u8> {
    let labels = name.split('.').filter(|l| !l.is_empty() && l.len() < 64);
    labels.flat_map(|l| [&[l.len() as u8], l.as_bytes()].concat()).chain([0]).collect()
}
/// 读出 at 处的域名，小写，以及它之后的位置。跟着压缩指针走。带有奇怪字符的不要。
pub fn dotted(m: &[u8], at: usize) -> Option<(String, usize)> {
    let (mut i, mut end, mut s) = (at, None, String::new());
    for _ in 0..128 {
        match *m.get(i)? {
            0 => return Some((s, end.unwrap_or(i + 1))),
            n if n < 64 => {
                let l = m.get(i + 1..i + 1 + n as usize)?;
                if s.len() + l.len() > 254 || !l.iter().all(|c| c.is_ascii_graphic() && *c != b'.') {
                    return None;
                }
                if !s.is_empty() {
                    s.push('.');
                }
                s.extend(l.iter().map(|c| c.to_ascii_lowercase() as char));
                i += 1 + n as usize;
            }
            n if n >= 192 => {
                end.get_or_insert(i + 2);
                i = ((n & 63) as usize) << 8 | *m.get(i + 1)? as usize;
            }
            _ => return None,
        }
    }
    None
}
/// 问的是哪种记录。
pub fn kind(m: &[u8]) -> u16 {
    skip(m, 12).and_then(|at| m.get(at..)?.first_chunk()).map_or(0, |b| u16::from_be_bytes(*b))
}
/// 应答里回答部分的记录。CNAME 的内容展开成不带压缩指针的。
pub fn records(m: &[u8]) -> Vec<Record> {
    let word = |at: usize| Some(u16::from_be_bytes(*m.get(at..)?.first_chunk()?));
    let read = || -> Option<Vec<Record>> {
        let mut at = 12;
        for _ in 0..word(4)? {
            at = skip(m, at)? + 4;
        }
        let mut out = vec![];
        for _ in 0..word(6)?.min(256) {
            let end = skip(m, at)?;
            let (kind, len) = (word(end)?, word(end + 8)? as usize);
            let ttl = u32::from_be_bytes(*m.get(end + 4..)?.first_chunk()?);
            let data = m.get(end + 10..end + 10 + len)?;
            let data = if kind == CNAME { dotted(m, end + 10).map(|x| encode(&x.0)) } else { Some(data.to_vec()) };
            if let (Some((name, _)), Some(data)) = (dotted(m, at), data) {
                out.push(Record { name, kind, ttl, data });
            }
            at = end + 10 + len;
        }
        Some(out)
    };
    read().unwrap_or_default()
}
/// 跳过 at 处的域名，不管里面写的是什么。
fn skip(m: &[u8], at: usize) -> Option<usize> {
    let mut i = at;
    loop {
        match *m.get(i)? {
            0 => return Some(i + 1),
            n if n < 64 => i += 1 + n as usize,
            n if n >= 192 => return Some(i + 2),
            _ => return None,
        }
    }
}
/// 由查询和记录写出应答。ask 是查询的报文，end 是问题部分的结尾，edns 表示查询带有 EDNS。
pub fn compose(ask: &[u8], end: usize, edns: bool, code: u8, list: &[Record]) -> Vec<u8> {
    let mut b = ask[..end].to_vec();
    (b[2], b[3]) = (0x84 | ask[2] & 1, 0x80 | code);
    b[6..12].fill(0);
    b[6..8].copy_from_slice(&(list.len() as u16).to_be_bytes());
    let asked = dotted(ask, 12).map(|x| x.0);
    for r in list {
        if Some(&r.name) == asked.as_ref() {
            b.extend([0xC0, 12]);
        } else {
            b.extend(encode(&r.name));
        }
        b.extend(r.kind.to_be_bytes());
        b.extend([0, 1]);
        b.extend(r.ttl.to_be_bytes());
        b.extend((r.data.len() as u16).to_be_bytes());
        b.extend(&r.data);
    }
    if edns {
        b[11] = 1;
        b.extend([0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0]);
    }
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }
    fn at(s: &str) -> Vec<SocketAddr> {
        vec![(ip(s), 53).into()]
    }
    fn book() -> Book {
        let rec = |n: &str, k, v: &str| (n.to_string(), k, v.to_string(), 300);
        Book {
            at: Some(ip("100.64.255.255")),
            domain: "wwg.internal".into(),
            hosts: [("nas".to_string(), vec![ip("100.64.0.2"), ip("fd77::2")]), ("a".to_string(), vec![ip("100.64.0.1")])].into(),
            labels: [
                ("web", vec!["100.64.0.1", "100.64.0.2"]),
                ("nas", vec!["100.64.0.1"]),
                ("*.web", vec!["100.64.0.1"]),
                ("*.app.web", vec!["100.64.0.2", "fd77::2"]),
            ]
            .map(|(l, a)| (l.to_string(), a.into_iter().map(ip).collect()))
            .into(),
            pools: vec!["100.64.0.0/16".parse().unwrap(), "fd77::/64".parse().unwrap()],
            zones: vec![
                Zone {
                    domain: "corp.example".into(),
                    search: false,
                    records: vec![
                        rec("db.corp.example", RecordType::A, "10.0.0.5"),
                        rec("db.corp.example", RecordType::A, "10.0.0.6"),
                        rec("www.corp.example", RecordType::Cname, "db.corp.example"),
                        rec("nas.corp.example", RecordType::Cname, "nas.wwg.internal."),
                        rec("out.corp.example", RecordType::Cname, "www.example.net"),
                        rec("loop.corp.example", RecordType::Cname, "loop.corp.example"),
                        rec("*.corp.example", RecordType::A, "10.0.0.9"),
                        rec("*.dev.corp.example", RecordType::A, "10.0.0.8"),
                    ],
                },
                Zone { domain: "x.wwg.internal".into(), search: false, records: vec![rec("y.x.wwg.internal", RecordType::Aaaa, "fd00::1")] },
            ],
            far: vec![Far { id: "r1".into(), domains: vec!["git.example.org".into(), "*.far.example".into()], servers: at("100.64.0.3") }],
            servers: vec![("example.org".into(), at("10.0.0.53")), ("sub.example.org".into(), at("10.0.0.54"))],
            rest: vec![],
        }
    }
    fn here(name: &str, kind: u16) -> (u8, Vec<String>) {
        let show = |r: &Record| r.addr().map_or_else(|| dotted(&r.data, 0).unwrap().0, |a| a.to_string());
        match book().find(name, kind) {
            Answer::Here(code, list) => (code, list.iter().map(show).collect()),
            x => panic!("{name}：{x:?}"),
        }
    }

    #[test]
    fn answers_from_the_book() {
        assert_eq!(here("nas.wwg.internal", A), (0, vec!["100.64.0.2".into()]));
        assert_eq!(here("nas.wwg.internal", AAAA), (0, vec!["fd77::2".into()]));
        assert_eq!(here("a.wwg.internal", AAAA), (0, vec![]));
        assert_eq!((here("b.wwg.internal", A).0, here("x.nas.wwg.internal", A).0, here("wwg.internal", A).0), (NAME_ERROR, NAME_ERROR, 0));
        assert_eq!(here("db.corp.example", A).1, ["10.0.0.5", "10.0.0.6"]);
        assert_eq!(here("db.corp.example", AAAA), (0, vec![]));
        assert_eq!(here("www.corp.example", A).1, ["db.corp.example", "10.0.0.5", "10.0.0.6"]);
        assert_eq!(here("www.corp.example", CNAME).1, ["db.corp.example"]);
        assert_eq!(here("nas.corp.example", A).1, ["nas.wwg.internal", "100.64.0.2"]);
        assert_eq!((here("other.corp.example", A).1, here("z.dev.corp.example", A).1), (vec!["10.0.0.9".to_string()], vec!["10.0.0.8".to_string()]));
        assert_eq!(here("loop.corp.example", A).0, 2);
        // 更具体的区域优先于设备域名
        assert_eq!((here("y.x.wwg.internal", AAAA).1, here("z.x.wwg.internal", A).0), (vec!["fd00::1".to_string()], NAME_ERROR));
        // 反向
        assert_eq!(here("2.0.64.100.in-addr.arpa", PTR).1, ["nas.wwg.internal"]);
        assert_eq!(here("9.0.64.100.in-addr.arpa", PTR).0, NAME_ERROR);
        assert_eq!((here("64.100.in-addr.arpa", 6), here("x.0.64.100.in-addr.arpa", PTR)), ((0, vec![]), (0, vec![])));
        let six = format!("2.{}7.7.d.f.ip6.arpa", "0.".repeat(27));
        assert_eq!(here(&six, PTR).1, ["nas.wwg.internal"]);
        for n in ["1.1.1.1.in-addr.arpa", "100.in-addr.arpa", "wwg.internal.example", "xwwg.internal"] {
            assert_eq!(book().find(n, PTR), Answer::Ask(vec![]), "{n}");
        }
    }

    /// 附加的域名：几台共用时轮流排在前面，不会盖过设备自己的域名，反查得到的仍是设备。
    #[test]
    fn labels_are_shared() {
        let (mut seen, both) = (std::collections::HashSet::new(), ["100.64.0.1", "100.64.0.2"]);
        for _ in 0..200 {
            let (code, mut got) = here("web.wwg.internal", A);
            seen.insert(got[0].clone());
            got.sort();
            assert_eq!((code, &got[..]), (0, &both.map(String::from)[..]));
        }
        assert_eq!(seen.len(), 2);
        assert_eq!(here("nas.wwg.internal", A).1, ["100.64.0.2"]);
        assert_eq!((here("a.web.wwg.internal", A).1, here("x.app.web.wwg.internal", A).1), (vec!["100.64.0.1".to_string()], vec!["100.64.0.2".to_string()]));
        assert_eq!((here("x.app.web.wwg.internal", AAAA).1, here("web.wwg.internal", AAAA)), (vec!["fd77::2".to_string()], (0, vec![])));
    }

    #[test]
    fn others_go_to_their_servers() {
        let b = book();
        assert_eq!(b.find("www.example.net", A), Answer::Ask(vec![]));
        assert_eq!((b.find("example.org", A), b.find("a.sub.example.org", A)), (Answer::Ask(at("10.0.0.53")), Answer::Ask(at("10.0.0.54"))));
        assert_eq!(b.find("git.example.org", A), Answer::Far("r1".into(), at("100.64.0.3")));
        assert_eq!(b.find("a.b.far.example", A), Answer::Far("r1".into(), at("100.64.0.3")));
        assert_eq!((b.find("far.example", A), b.find("x.git.example.org", A)), (Answer::Ask(vec![]), Answer::Ask(at("10.0.0.53"))));
        let Answer::Chase(got, name, to) = b.find("out.corp.example", A) else { panic!() };
        assert_eq!((got.len(), &name[..], *to), (1, "www.example.net", Answer::Ask(vec![])));
        let all = b.domains();
        for d in ["wwg.internal", "corp.example", "example.org", "git.example.org", "far.example", "64.100.in-addr.arpa"] {
            assert!(all.contains(&d.to_string()), "{d}：{all:?}");
        }
        assert!(all.iter().any(|d| d.ends_with("7.7.d.f.ip6.arpa")) && !all.iter().any(|d| d.contains('*')));
        let of = |s: &str| reverse(&s.parse().unwrap());
        assert_eq!(
            (of("10.0.0.0/8"), of("192.168.4.0/23")),
            (vec!["10.in-addr.arpa".to_string()], ["4", "5"].map(|x| format!("{x}.168.192.in-addr.arpa")).to_vec())
        );
        assert_eq!((of("100.64.0.0/10").len(), of("172.16.0.0/12").len(), of("100.64.0.0/30").len()), (0, 16, 4));
    }

    #[test]
    fn messages() {
        let ask = [&[1, 2, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0][..], &encode("Www.Corp.example"), &[0, 1, 0, 1]].concat();
        let Answer::Here(code, list) = book().find(&dotted(&ask, 12).unwrap().0, A) else { panic!() };
        let r = compose(&ask, ask.len(), true, code, &list);
        assert_eq!((r[2], r[3], r[7], r[11]), (0x85, 0x80, 3, 1));
        assert_eq!(records(&r), list);
        // 带压缩指针的应答；残缺的、指针成环的不会出错
        let tail = [&[0xC0, 12, 0, 5, 0, 1, 0, 0, 0, 9, 0, 4, 1, b'x', 0xC0, 16][..], &[0xC0, 42, 0, 1, 0, 1, 0, 0, 0, 9, 0, 4, 1, 2, 3, 4]].concat();
        let mut m = [&ask[..], &tail].concat();
        m[7] = 2;
        let got = records(&m);
        assert_eq!((got.len(), dotted(&got[0].data, 0).unwrap().0), (2, "x.corp.example".to_string()));
        assert_eq!(got[1].addr(), Some(ip("1.2.3.4")));
        (0..m.len()).for_each(|n| drop(records(&m[..n])));
        assert_eq!(dotted(&[0xC0, 0], 0), None);
        let mut rng = wwg_base::Rng(3);
        for _ in 0..20_000 {
            let mut x = m.clone();
            (0..1 + rng.below(4)).for_each(|_| x[rng.below(m.len() as u64) as usize] = rng.below(256) as u8);
            records(&x);
        }
    }
}
