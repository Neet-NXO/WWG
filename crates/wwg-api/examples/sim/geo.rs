//! 造一份很小的 MaxMind DB，供测试和开发网页用。
//!
//! 各项依次是网段、国家代码、国家名、城市、城市的 GeoNames 编号；城市为空、编号为 0 的不写。

use std::collections::HashMap;

pub type Entry<'a> = (&'a str, &'a str, &'a str, &'a str, u32);

/// 模拟的设备都在 198.51.100.0/24 里。
pub const SAMPLE: [Entry<'static>; 5] = [
    ("198.51.100.0/26", "JP", "Japan", "Tokyo", 1_850_147),
    ("198.51.100.64/26", "DE", "Germany", "Frankfurt am Main (Innenstadt)", 0),
    ("198.51.100.128/26", "SG", "Singapore", "Singapore", 1_880_252),
    ("198.51.100.192/26", "CN", "China", "Hangzhou", 1_808_926),
    ("2001:db8::/32", "JP", "Japan", "Osaka", 1_853_909),
];

fn text(s: &str) -> Vec<u8> {
    let n = s.len();
    let head = if n < 29 { vec![2 << 5 | n as u8] } else { vec![2 << 5 | 29, (n - 29) as u8] };
    [&head, s.as_bytes()].concat()
}
fn uint(n: u32) -> Vec<u8> {
    [&[6 << 5 | 4][..], &n.to_be_bytes()].concat()
}
fn map(items: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let mut b = vec![7 << 5 | items.len() as u8];
    items.iter().for_each(|(k, v)| b.extend([text(k), v.clone()].concat()));
    b
}
fn pointer(to: usize) -> Vec<u8> {
    match to {
        0..2048 => vec![1 << 5 | (to >> 8) as u8, to as u8],
        _ => vec![1 << 5 | 1 << 3 | ((to - 2048) >> 16) as u8, ((to - 2048) >> 8) as u8, (to - 2048) as u8],
    }
}

/// `bits` 是树里一条记录的位数：24、28 或 32。
pub fn build(kind: &str, bits: u32, all: &[Entry]) -> Vec<u8> {
    #[derive(Clone, Copy)]
    enum To {
        Nothing,
        Node(usize),
        Data(usize),
    }
    let (mut tree, mut data, mut countries) = (vec![[To::Nothing; 2]], vec![], HashMap::new());
    for (net, code, country, city, id) in all {
        let (ip, len) = net.split_once('/').unwrap();
        let len: u32 = len.parse().unwrap();
        let (ip, len) = match ip.parse().unwrap() {
            std::net::IpAddr::V4(a) => (u128::from(a.to_bits()), len + 96),
            std::net::IpAddr::V6(a) => (a.to_bits(), len),
        };
        // 国家只写一次，以后用指针引用，与真实的数据库一样。
        let at = *countries.entry(*code).or_insert_with(|| {
            let at = data.len();
            data.extend(map(&[("iso_code", text(code)), ("names", map(&[("de", text("?")), ("en", text(country))]))]));
            at
        });
        let mut record = vec![("country", pointer(at))];
        if !city.is_empty() {
            let mut c = vec![("names", map(&[("en", text(city))]))];
            if *id != 0 {
                c.insert(0, ("geoname_id", uint(*id)));
            }
            record.insert(0, ("city", map(&c)));
        }
        let at = data.len();
        data.extend(map(&record));
        let mut n = 0;
        for i in 0..len {
            let side = (ip >> (127 - i) & 1) as usize;
            if i == len - 1 {
                tree[n][side] = To::Data(at);
            } else if let To::Node(next) = tree[n][side] {
                n = next;
            } else {
                tree.push([To::Nothing; 2]);
                tree[n][side] = To::Node(tree.len() - 1);
                n = tree.len() - 1;
            }
        }
    }
    let mut out = vec![];
    for node in &tree {
        let [a, b] = node.map(|t| match t {
            To::Nothing => tree.len(),
            To::Node(n) => n,
            To::Data(at) => tree.len() + 16 + at,
        } as u32);
        match bits {
            24 => out.extend([&a.to_be_bytes()[1..], &b.to_be_bytes()[1..]].concat()),
            28 => out.extend([&a.to_be_bytes()[1..], &[((a >> 24) << 4 | b >> 24) as u8], &b.to_be_bytes()[1..]].concat()),
            _ => out.extend([a.to_be_bytes(), b.to_be_bytes()].concat()),
        }
    }
    out.extend([0; 16]);
    out.extend(data);
    out.extend(b"\xab\xcd\xefMaxMind.com");
    out.extend(map(&[
        ("node_count", uint(tree.len() as u32)),
        ("record_size", uint(bits)),
        ("ip_version", uint(6)),
        ("binary_format_major_version", uint(2)),
        ("build_epoch", uint(1_796_083_200)),
        ("database_type", text(kind)),
    ]));
    out
}
