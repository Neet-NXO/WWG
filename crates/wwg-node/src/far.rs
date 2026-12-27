//! 按域名走指定的设备：域名由那台设备解析，解析出来的地址也经它去。
//!
//! 使用的一方在把应答交给程序之前先设好路由，所以第一个包就走对了。负责转发的一方记下自己给出过哪些地址，
//! 规则按域名写时靠它核对；它重启、或者换成了另一台时，使用的一方把记着的域名再问一遍。
use crate::names::{A, AAAA, records};
use std::collections::HashMap;
use std::net::IpAddr;
use wwg_base::Prefix;

/// 域名不再指向某个地址之后，路由再留这么久：进行中的连接还在用它。
const STAY: f64 = 3600.0;
/// 隔这么久再问一次，负责转发的一方因此不会忘记。
const AGAIN: f64 = 6.0 * 3600.0;
/// 本机的程序这么久没有问过的，不再记着。
const IDLE: f64 = 24.0 * 3600.0;
/// 最多记这么多个地址。
const MOST: usize = 1024;
/// 转发的一方最多记这么多个地址，每个地址最多记这么多个域名。
const SERVED: usize = 16_384;
const SHARED: usize = 16;

/// 应答里的地址。指向本机自己、本机所在的局域网和成员的不要：那样会让别的设备接管本地的流量。
pub fn addresses(answer: &[u8], six: bool, taken: &[Prefix]) -> Vec<IpAddr> {
    let odd = |a: &IpAddr| match a {
        IpAddr::V4(a) => a.is_loopback() || a.is_link_local() || a.is_multicast() || a.is_broadcast() || a.octets()[0] == 0,
        IpAddr::V6(a) => !six || a.is_loopback() || a.is_unicast_link_local() || a.is_multicast() || a.is_unspecified() || a.to_ipv4_mapped().is_some(),
    };
    let list = records(answer).into_iter().filter_map(|r| r.addr());
    list.filter(|a| !odd(a) && !taken.iter().any(|p| p.contains(*a))).collect()
}

/// 一个域名解析到的地址。
struct Seen {
    /// 地址，和最近一次在应答里看到它的时刻。
    at: Vec<(IpAddr, f64)>,
    /// 最近一次得到应答的时刻：IPv4、IPv6。
    fresh: [f64; 2],
    /// 本机的程序最近一次来问的时刻。
    asked: f64,
}
/// 使用的一方：各项资源的各个域名。
#[derive(Default)]
pub struct Learned(HashMap<(String, String), Seen>);
impl Learned {
    /// 记下一次应答，返回有没有新的地址。kind 是问的记录类型，mine 表示是本机的程序问的。
    pub fn note(&mut self, now: f64, id: &str, name: &str, kind: u16, got: &[IpAddr], mine: bool) -> bool {
        if ![A, AAAA].contains(&kind) || got.is_empty() && !self.0.contains_key(&(id.into(), name.into())) {
            return false;
        }
        let s = self.0.entry((id.into(), name.into())).or_insert(Seen { at: vec![], fresh: [now; 2], asked: now });
        s.fresh[(kind == AAAA) as usize] = now;
        if mine {
            s.asked = now;
        }
        let mut new = false;
        for a in got {
            match s.at.iter_mut().find(|x| x.0 == *a) {
                Some(x) => x.1 = now,
                None => {
                    s.at.push((*a, now));
                    new = true;
                }
            }
        }
        while self.0.values().map(|s| s.at.len()).sum::<usize>() > MOST && self.0.len() > 1 {
            let old = self.0.iter().min_by(|a, b| a.1.asked.total_cmp(&b.1.asked)).map(|x| x.0.clone());
            old.and_then(|k| self.0.remove(&k));
        }
        new
    }
    pub fn at(&self, id: &str) -> impl Iterator<Item = IpAddr> {
        let mut all: Vec<IpAddr> = self.0.iter().filter(|x| x.0.0 == id).flat_map(|x| x.1.at.iter().map(|a| a.0)).collect();
        all.sort();
        all.dedup();
        all.into_iter()
    }
    /// 各个地址是解析哪个域名得来的。
    pub fn names(&self) -> HashMap<IpAddr, &str> {
        self.0.iter().flat_map(|((_, name), s)| s.at.iter().map(move |a| (a.0, &**name))).collect()
    }
    /// 去掉过时的，返回有没有变化。keep 说明某一项还在不在，在的话旧地址要不要一直留着。
    pub fn tidy(&mut self, now: f64, keep: impl Fn(&str) -> Option<bool>) -> bool {
        let count = |m: &Self| m.0.values().map(|s| s.at.len()).sum::<usize>();
        let before = count(self);
        self.0.retain(|(id, _), s| {
            let Some(keep) = keep(id) else { return false };
            // 刚问过却没有再看到的，才是换掉了；一直没有机会再问的不算。
            s.at.retain(|x| keep || x.1 >= s.fresh[x.0.is_ipv6() as usize] || now - x.1 < STAY);
            keep || now - s.asked < IDLE
        });
        count(self) != before
    }
    /// 要再问一遍的域名和记录类型。all 为假时只要很久没有问过的。
    pub fn stale(&self, now: f64, all: bool, id: impl Fn(&str) -> bool) -> Vec<(String, String, u16)> {
        let one = |((id, name), s): (&(String, String), &Seen)| {
            let due = |six: bool| (all || now - s.fresh[six as usize] > AGAIN) && s.at.iter().any(|a| a.0.is_ipv6() == six);
            [(A, due(false)), (AAAA, due(true))].into_iter().filter(|x| x.1).map(|x| (id.clone(), name.clone(), x.0)).collect::<Vec<_>>()
        };
        self.0.iter().filter(|x| id(&x.0.0)).flat_map(one).collect()
    }
}

/// 转发的一方记下给出过的地址。
pub fn serve(names: &mut HashMap<IpAddr, Vec<(String, f64)>>, now: f64, name: &str, got: &[IpAddr]) {
    for a in got {
        if names.len() >= SERVED && !names.contains_key(a) {
            forget(names, now);
            if names.len() >= SERVED {
                return;
            }
        }
        let list = names.entry(*a).or_default();
        match list.iter_mut().find(|x| x.0 == name) {
            Some(x) => x.1 = now,
            None => {
                if list.len() >= SHARED {
                    let old = (0..list.len()).min_by(|a, b| list[*a].1.total_cmp(&list[*b].1)).unwrap_or(0);
                    list.swap_remove(old);
                }
                list.push((name.into(), now));
            }
        }
    }
}
/// 一天没有人再问的不再算数。使用的一方隔几小时就会再问一次。
pub fn forget(names: &mut HashMap<IpAddr, Vec<(String, f64)>>, now: f64) {
    names.retain(|_, v| {
        v.retain(|x| now - x.1 < IDLE);
        !v.is_empty()
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::names::{Record, compose, encode};

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn addresses_worth_a_route() {
        let ask = [&[1, 2, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0][..], &encode("a.example"), &[0, 1, 0, 1]].concat();
        let list =
            ["10.0.0.5", "127.0.0.1", "169.254.169.254", "0.0.0.0", "192.168.1.1", "100.64.0.3", "8.8.8.8", "fd00::5", "::1", "fe80::1", "::ffff:1.2.3.4"];
        let rec = |a: &str| match ip(a) {
            IpAddr::V4(x) => Record { name: "a.example".into(), kind: A, ttl: 5, data: x.octets().to_vec() },
            IpAddr::V6(x) => Record { name: "a.example".into(), kind: AAAA, ttl: 5, data: x.octets().to_vec() },
        };
        let m = compose(&ask, ask.len(), false, 0, &list.map(rec));
        let taken = ["192.168.1.0/24", "100.64.0.0/16"].map(|p| p.parse().unwrap());
        assert_eq!(addresses(&m, true, &taken), ["10.0.0.5", "8.8.8.8", "fd00::5"].map(ip));
        assert_eq!(addresses(&m, false, &taken), ["10.0.0.5", "8.8.8.8"].map(ip));
    }

    #[test]
    fn old_addresses_stay_for_a_while() {
        let (mut l, keep) = (Learned::default(), |_: &str| Some(false));
        let (a, b) = (ip("10.0.0.1"), ip("10.0.0.2"));
        assert!(!l.note(0.0, "r", "x.example", A, &[], true) && l.note(0.0, "r", "x.example", A, &[a], true) && !l.note(1.0, "r", "x.example", A, &[a], true));
        assert!(l.note(10.0, "r", "x.example", A, &[b], true));
        assert_eq!(l.at("r").collect::<Vec<_>>(), [a, b]);
        assert!(!l.tidy(1000.0, keep) && l.tidy(4000.0, keep));
        assert_eq!(l.at("r").collect::<Vec<_>>(), [b]);
        // 只问到 IPv4 的结果，说明不了 IPv6 地址有没有换
        let six = ip("fd00::1");
        l.note(4000.0, "6", "x.example", AAAA, &[six], true);
        l.note(4000.1, "6", "x.example", A, &[a], true);
        assert!(!l.tidy(9000.0, keep) && l.at("6").eq([a, six]) && l.tidy(9000.0, |id| (id == "r").then_some(false)));
        // 没有再问过，就不知道有没有换；隔六小时问一次
        assert!(l.stale(20_000.0, false, |_| true).is_empty() && l.stale(20_000.0, true, |id| id != "r").is_empty());
        assert_eq!(l.stale(22_000.0, false, |_| true), [("r".to_string(), "x.example".to_string(), A)]);
        assert!(!l.tidy(80_000.0, keep) && l.tidy(90_000.0, keep) && l.at("r").next().is_none());
        // 要求一直留着的，和已经取消的
        l.note(0.0, "k", "x.example", A, &[a], true);
        l.note(9.0, "k", "x.example", A, &[b], false);
        assert!(!l.tidy(1e6, |_| Some(true)) && l.at("k").count() == 2 && l.tidy(1e6, |_| None));
        for i in 0..3000u32 {
            l.note(i as f64, "r", &format!("h{i}"), A, &[std::net::Ipv4Addr::from(i + (10 << 24)).into()], true);
        }
        assert!(l.at("r").count() == MOST && l.at("r").next() == Some(ip("10.0.7.184")));
    }

    #[test]
    fn served_names() {
        let mut m = HashMap::new();
        serve(&mut m, 0.0, "a.example", &[ip("10.0.0.1")]);
        (0..40).for_each(|i| serve(&mut m, 1.0 + i as f64, &format!("h{i}.example"), &[ip("10.0.0.1")]));
        let list = &m[&ip("10.0.0.1")];
        assert!(list.len() == SHARED && !list.iter().any(|x| x.0 == "a.example") && list.iter().any(|x| x.0 == "h39.example"));
        forget(&mut m, IDLE + 41.5);
        assert!(m.is_empty());
    }
}
