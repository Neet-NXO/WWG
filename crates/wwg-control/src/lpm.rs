//! 最长前缀匹配。把互相嵌套的网段摊平成首尾相接的区间，查一次就是一次二分：
//! 表是两段连续的数组，一千个成员时 IPv4 部分约 16 KB，整个在高速缓存里。
use std::net::IpAddr;
use wwg_base::Prefix;

/// 目的地址到提供者的表。成员表变化时重建，查找不分配内存。
#[derive(Clone, Debug)]
pub struct Lpm<V> {
    v4: Flat<u32>,
    v6: Flat<u128>,
    /// 各网段的提供者连续存放；spans 是起止位置，第 0 项表示没有。
    values: Vec<V>,
    spans: Vec<(u32, u32)>,
}
#[derive(Clone, Debug)]
struct Flat<K> {
    /// 各区间的起点，从 0 开始，到下一个起点为止。
    starts: Vec<K>,
    span: Vec<u32>,
}

impl<V> Default for Lpm<V> {
    fn default() -> Self {
        Lpm::new(vec![])
    }
}
impl<V> Lpm<V> {
    /// 同一网段可以出现多次，提供者保持给出的先后。
    pub fn new(mut entries: Vec<(Prefix, V)>) -> Lpm<V> {
        entries.sort_by_key(|e| e.0); // 稳定排序；同一起点时短的在前，即外层在前
        let (mut values, mut spans, mut last) = (Vec::with_capacity(entries.len()), vec![(0, 0)], None);
        let (mut v4, mut v6) = (vec![], vec![]);
        for (p, v) in entries {
            if last != Some(p) {
                last = Some(p);
                match p.addr {
                    IpAddr::V4(a) => {
                        let a = a.to_bits();
                        v4.push((a, a | u32::MAX.checked_shr(p.len as u32).unwrap_or(0), spans.len() as u32));
                    }
                    IpAddr::V6(a) => {
                        let a = a.to_bits();
                        v6.push((a, a | u128::MAX.checked_shr(p.len as u32).unwrap_or(0), spans.len() as u32));
                    }
                }
                spans.push((values.len() as u32, values.len() as u32));
            }
            values.push(v);
            spans.last_mut().unwrap().1 += 1;
        }
        Lpm { v4: flatten(v4, 0, |k| k.checked_add(1)), v6: flatten(v6, 0, |k| k.checked_add(1)), values, spans }
    }
    /// 含有该地址的最长网段的全部提供者；没有时为空。
    #[inline]
    pub fn lookup(&self, a: IpAddr) -> &[V] {
        let (from, to) = self.spans[match a {
            IpAddr::V4(a) => self.v4.find(a.to_bits()),
            IpAddr::V6(a) => self.v6.find(a.to_bits()),
        }];
        &self.values[from as usize..to as usize]
    }
}
impl<K: Copy + Ord> Flat<K> {
    #[inline]
    fn find(&self, k: K) -> usize {
        // 第一个起点是 0，所以结果至少为 1
        self.span[self.starts.partition_point(|s| *s <= k) - 1] as usize
    }
    /// 从 at 起归 span。同一起点以后写的为准：先写外层，再写内层。
    fn put(&mut self, at: K, span: u32) {
        if self.starts.last() == Some(&at) {
            self.starts.pop();
            self.span.pop();
        }
        if self.span.last() != Some(&span) {
            self.starts.push(at);
            self.span.push(span);
        }
    }
}
/// items 为 (起点, 终点, 编号)，按起点排序，外层在前。
fn flatten<K: Copy + Ord>(items: Vec<(K, K, u32)>, zero: K, next: impl Fn(K) -> Option<K>) -> Flat<K> {
    let mut f = Flat { starts: vec![zero], span: vec![0] };
    let mut open: Vec<(K, u32)> = vec![]; // 尚未结束的外层网段
    for item in items.into_iter().map(Some).chain([None]) {
        while let Some(&(end, _)) = open.last()
            && item.is_none_or(|i| end < i.0)
        {
            open.pop();
            if let Some(at) = next(end) {
                f.put(at, open.last().map_or(0, |o| o.1));
            }
        }
        if let Some((from, to, span)) = item {
            f.put(from, span);
            open.push((to, span));
        }
    }
    f
}

#[cfg(test)]
mod tests {
    use super::*;
    use wwg_base::Rng;

    /// 朴素查找：最长的网段，提供者按给出的先后。
    fn naive(all: &[(Prefix, u32)], a: IpAddr) -> Vec<u32> {
        let best = all.iter().filter(|e| e.0.contains(a)).map(|e| e.0.len).max();
        all.iter().filter(|e| Some(e.0.len) == best && e.0.contains(a)).map(|e| e.1).collect()
    }
    #[test]
    fn matches_naive() {
        let mut rng = Rng(3);
        for round in 0..300 {
            // 地址挤在很小的范围里，并故意取到两端，让网段大量嵌套、相邻、重复
            let v6 = round % 2 == 1;
            let addr = |rng: &mut Rng| -> IpAddr {
                let x = rng.next();
                if v6 {
                    let low = (x as u128 & 0xF0F) << if x >> 60 & 1 == 0 { 60 } else { 0 };
                    if x >> 63 == 0 { low.into_v6() } else { (!low).into_v6() }
                } else {
                    let low = (x as u32 & 0xF0F) << if x >> 60 & 1 == 0 { 12 } else { 0 };
                    IpAddr::from(std::net::Ipv4Addr::from(if x >> 63 == 0 { low } else { !low }))
                }
            };
            let n = rng.below(120);
            let all: Vec<(Prefix, u32)> = (0..n)
                .map(|i| {
                    let max = if v6 { 128 } else { 32 };
                    let len = if rng.below(12) == 0 { 0 } else { max - rng.below(max / 2 + 1) };
                    (Prefix::new(addr(&mut rng), len as u8), i as u32)
                })
                .collect();
            let t = Lpm::new(all.clone());
            for _ in 0..400 {
                let a = addr(&mut rng);
                assert_eq!(t.lookup(a), naive(&all, a), "{a} {all:?}");
            }
            for (p, _) in &all {
                assert_eq!(t.lookup(p.addr), naive(&all, p.addr));
            }
        }
    }
    trait IntoV6 {
        fn into_v6(self) -> IpAddr;
    }
    impl IntoV6 for u128 {
        fn into_v6(self) -> IpAddr {
            std::net::Ipv6Addr::from(self).into()
        }
    }
    #[test]
    fn ends_of_the_range() {
        let p = |s: &str| s.parse::<Prefix>().unwrap();
        let none: Lpm<u8> = Lpm::default();
        assert!(none.lookup([0, 0, 0, 0].into()).is_empty() && none.lookup([255; 4].into()).is_empty());
        let t = Lpm::new(vec![(p("0.0.0.0/0"), 0), (p("255.255.255.255/32"), 1), (p("0.0.0.0/32"), 2), (p("::/0"), 3)]);
        let at = |s: &str| t.lookup(s.parse().unwrap());
        assert_eq!((at("0.0.0.0"), at("0.0.0.1"), at("255.255.255.254"), at("255.255.255.255")), (&[2][..], &[0][..], &[0][..], &[1][..]));
        assert_eq!((at("::"), at("ffff::ffff")), (&[3][..], &[3][..]));
    }
    /// 不判断快慢，只在 `--nocapture` 时打印；正式的数字用 `--release` 看。
    #[test]
    fn speed() {
        let mut rng = Rng(4);
        let host = |i: u32| IpAddr::from(std::net::Ipv4Addr::from(0x6440_0001 + i * 7));
        let t = Lpm::new((0..1000).map(|i| (Prefix::host(host(i)), i)).collect());
        let probes: Vec<IpAddr> = (0..4096).map(|_| host(rng.below(1000) as u32)).collect();
        let (t0, mut sum) = (std::time::Instant::now(), 0u64);
        for _ in 0..50 {
            sum += probes.iter().map(|a| t.lookup(*a)[0] as u64).sum::<u64>();
        }
        println!("每次查找 {:.1} ns（{sum}）", t0.elapsed().as_nanos() as f64 / 50.0 / 4096.0);
    }
}
