//! 网络混淆密钥（NOK）的新旧交替：新的先发给大家，过一会儿才启用，旧的再留 24 小时。
use crate::codec::key;
use crate::msg::NokInfo;
use serde::{Deserialize, Serialize};
use wwg_crypto::Key;

/// 新密钥发出后多久启用（秒）：留出时间，让在线的成员都收到。
const LEAD: u64 = 60;
const KEPT: u64 = 24 * 3600;
/// 最多保留这么多把。
const MOST: usize = 32;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Nok {
    pub id: u32,
    #[serde(with = "key")]
    pub key: Key,
    /// 从何时起用于发送，Unix 秒。
    pub from: u64,
    /// 用到何时为止，0 为不限。
    pub until: u64,
}
impl Nok {
    fn live(&self, now: u64) -> bool {
        self.until == 0 || now < self.until
    }
}
/// 旧的在前。
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Noks(Vec<Nok>);

impl Noks {
    /// 最新一把的编号；还没有时为 0。
    pub fn latest(&self) -> u32 {
        self.0.last().map_or(0, |n| n.id)
    }
    /// 现在用于发送的一把：已到启用时刻的里面最新的。
    pub fn current(&self, now: u64) -> Option<&Nok> {
        self.0.iter().rev().find(|n| n.from <= now).or(self.0.last())
    }
    /// 现在有效的全部密钥。用于发送的排在第一，其余新的在前。
    pub fn live(&self, now: u64) -> Vec<Key> {
        self.pick(now, |n| n.live(now))
    }
    /// 连同已经过期的。控制器用它们认出离线太久、错过了轮换的成员。
    pub(crate) fn all(&self, now: u64) -> Vec<Key> {
        self.pick(now, |_| true)
    }
    fn pick(&self, now: u64, want: impl Fn(&Nok) -> bool) -> Vec<Key> {
        let Some(first) = self.current(now) else { return vec![] };
        let rest = self.0.iter().rev().filter(|n| n.id != first.id && want(n));
        std::iter::once(first).chain(rest).map(|n| n.key.clone()).collect()
    }
    /// 用于发送的那把的编号，和有效的把数。两者都没变，live 的结果就没变；收到新的密钥时另有通知。
    pub(crate) fn stamp(&self, now: u64) -> (u32, usize) {
        (self.current(now).map_or(0, |n| n.id), self.0.iter().filter(|n| n.live(now)).count())
    }
    /// live 的结果下一次改变的时刻。
    pub(crate) fn next(&self, now: u64) -> Option<u64> {
        self.0.iter().flat_map(|n| [n.from, n.until]).filter(|t| *t > now).min()
    }
    /// 最新一把是何时启用的。
    pub(crate) fn since(&self) -> u64 {
        self.0.last().map_or(0, |n| n.from)
    }
    pub(crate) fn rotate(&mut self, now: u64) {
        let from = if self.0.is_empty() { now } else { now + LEAD };
        // 时钟曾经快了很多又拨回时，以前定下的期限也要提前，否则被踢的成员知道的密钥会一直有效
        for n in self.0.iter_mut().filter(|n| n.until == 0 || n.until > from + KEPT) {
            n.until = from + KEPT;
        }
        self.0.push(Nok { id: self.latest() + 1, key: Key::random(), from, until: 0 });
        self.0.drain(..self.0.len().saturating_sub(MOST));
    }
    pub(crate) fn info(&self, now: u64) -> Vec<NokInfo> {
        let secs = |t: u64| t.saturating_sub(now).min(u32::MAX as u64) as u32;
        let live = self.0.iter().filter(|n| n.live(now));
        live.map(|n| NokInfo { id: n.id, key: n.key.clone(), after: secs(n.from), left: (n.until != 0).then(|| secs(n.until)) }).collect()
    }
    pub(crate) fn adopt(now: u64, mut all: Vec<NokInfo>) -> Noks {
        all.sort_by_key(|n| n.id);
        all.drain(..all.len().saturating_sub(MOST));
        let one = |n: NokInfo| Nok { id: n.id, key: n.key, from: now + n.after as u64, until: n.left.map_or(0, |l| now + l.max(1) as u64) };
        Noks(all.into_iter().map(one).collect())
    }
    pub(crate) fn valid(&self) -> bool {
        !self.0.is_empty() && self.0.is_sorted_by(|a, b| a.id < b.id) && self.latest() != u32::MAX
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn handover() {
        let mut a = Noks::default();
        assert!(a.live(5).is_empty() && !a.valid());
        a.rotate(1000);
        let k1 = a.live(1000);
        a.rotate(2000);
        // 成员的时钟慢 500 秒
        let b = Noks::adopt(1500, a.info(2000));
        for (n, t) in [(&a, 2000), (&b, 1500)] {
            let at = |s: u64| n.live(t + s);
            assert_eq!((at(0).len(), at(0)[0].clone()), (2, k1[0].clone()));
            assert_eq!((at(LEAD - 1)[0].clone(), at(LEAD).len()), (k1[0].clone(), 2));
            assert_eq!(at(LEAD)[1], k1[0]);
            assert_eq!((at(LEAD + KEPT - 1).len(), at(LEAD + KEPT).len()), (2, 1));
            assert_eq!((n.next(t), n.next(t + LEAD), n.next(t + LEAD + KEPT)), (Some(t + LEAD), Some(t + LEAD + KEPT), None));
        }
        assert_eq!(a.all(1 << 40).len(), 2);
        for i in 0..100 {
            a.rotate(3000 + i);
        }
        assert_eq!((a.0.len(), a.latest(), a.valid()), (MOST, 102, true));
        // 时钟被拨回很早以前，也总有一把可用
        assert!(!a.live(0).is_empty());
        // 时钟快了很多年时轮换过，拨回之后再轮换：以前的密钥仍然只多留 24 小时
        let mut a = Noks::default();
        a.rotate(1000);
        a.rotate(1 << 40);
        a.rotate(2000);
        assert_eq!((a.live(2000 + LEAD).len(), a.live(2000 + LEAD + KEPT).len()), (3, 1));
    }
}
