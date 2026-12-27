//! 缺包登记表。
const FIRST: usize = 64;
/// 最多同时跨越这么多个编号，再早的自动放弃。
const MOST: usize = 1 << if wwg_base::SMALL { 15 } else { 17 };

/// 每个编号一个比特，外加应到时刻。登记、注销和查找都是常数时间，按窗口查找每次跳过 64 个编号。
/// 多承载时几乎每个包都会短暂缺一下，用树形表太慢。表按实际跨度增减，空闲时不到 1 KB。
#[derive(Clone)]
pub struct Gaps {
    bits: Vec<u64>,
    asked: Vec<u64>, // 已请求重传
    since: Vec<f64>,
    lo: u64, // 此前的都不缺
    hi: u64, // 此后的都还没登记
    len: usize,
}
impl Default for Gaps {
    fn default() -> Self {
        Gaps { bits: vec![0; FIRST / 64], asked: vec![0; FIRST / 64], since: vec![0.0; FIRST], lo: 0, hi: 0, len: 0 }
    }
}
impl Gaps {
    /// 从编号 at 开始登记。
    pub fn starting(at: u64) -> Gaps {
        Gaps { lo: at, hi: at, ..Default::default() }
    }
    fn at(&self, sid: u64) -> (usize, u64) {
        ((sid / 64) as usize & (self.bits.len() - 1), 1 << (sid % 64))
    }
    fn cell(&self, sid: u64) -> usize {
        sid as usize & (self.since.len() - 1)
    }
    /// 为编号 hi 腾出位置：表满时加倍，到上限后放弃最早的。
    fn room(&mut self) {
        if self.hi - self.lo < self.since.len() as u64 {
            return;
        }
        if self.since.len() < MOST {
            self.resize(self.since.len() * 2);
        } else {
            let old = self.lo;
            self.remove(old);
            self.lo = self.lo.max(old + 1);
        }
    }
    fn resize(&mut self, n: usize) {
        let mut new = Gaps { bits: vec![0; n / 64], asked: vec![0; n / 64], since: vec![0.0; n], ..*self };
        for sid in self.iter() {
            let ((i, b), k) = (new.at(sid), new.cell(sid));
            new.bits[i] |= b;
            new.since[k] = self.since[self.cell(sid)];
            if self.asked(sid) {
                new.asked[i] |= b;
            }
        }
        *self = new;
    }
    /// 空闲时收回内存。
    pub fn shrink(&mut self) {
        if self.len == 0 && self.since.len() > FIRST {
            self.lo = self.hi;
            self.resize(FIRST);
        }
    }
    /// 登记 hi 到 upto 之间的全部编号。
    pub fn grow(&mut self, upto: u64, t: f64) {
        // 一次跨得太远时，只登记最后能放下的部分。
        if upto > self.hi + MOST as u64 {
            *self = Gaps::starting(upto - MOST as u64);
        }
        while self.hi < upto {
            self.room();
            let ((i, b), k) = (self.at(self.hi), self.cell(self.hi));
            self.bits[i] |= b;
            self.asked[i] &= !b;
            self.since[k] = t;
            self.hi += 1;
            self.len += 1;
        }
    }
    /// 下一个编号已按序到达，不必登记。
    #[inline]
    pub fn skip(&mut self) {
        if self.len == 0 {
            self.lo = self.hi + 1;
        } else {
            self.room();
        }
        self.hi += 1;
    }
    #[inline]
    pub fn has(&self, sid: u64) -> bool {
        let (i, b) = self.at(sid);
        sid >= self.lo && sid < self.hi && self.bits[i] & b != 0
    }
    /// 应到时刻。
    #[inline]
    pub fn since(&self, sid: u64) -> Option<f64> {
        self.has(sid).then(|| self.since[self.cell(sid)])
    }
    pub fn asked(&self, sid: u64) -> bool {
        let (i, b) = self.at(sid);
        self.asked[i] & b != 0
    }
    pub fn ask(&mut self, sid: u64) {
        let (i, b) = self.at(sid);
        self.asked[i] |= b;
    }
    /// 注销；返回应到时刻和是否请求过重传。
    pub fn remove(&mut self, sid: u64) -> Option<(f64, bool)> {
        let since = self.since(sid)?;
        let (i, b) = self.at(sid);
        self.bits[i] &= !b;
        self.len -= 1;
        if sid == self.lo {
            self.lo = self.next(sid, self.hi).unwrap_or(self.hi);
        }
        Some((since, self.asked[i] & b != 0))
    }
    /// [at, end) 中第一个缺的编号。
    pub fn next(&self, at: u64, end: u64) -> Option<u64> {
        if self.len == 0 {
            return None;
        }
        let (mut at, end) = (at.max(self.lo), end.min(self.hi));
        while at < end {
            let word = self.bits[self.at(at).0] >> (at % 64);
            if word != 0 {
                let sid = at + word.trailing_zeros() as u64;
                return (sid < end).then_some(sid);
            }
            at = (at / 64 + 1) * 64;
        }
        None
    }
    /// [at, end) 中全部缺的编号，从小到大。
    pub fn range(&self, at: u64, end: u64) -> impl Iterator<Item = u64> + '_ {
        let mut at = at;
        std::iter::from_fn(move || {
            let sid = self.next(at, end)?;
            at = sid + 1;
            Some(sid)
        })
    }
    pub fn iter(&self) -> impl Iterator<Item = u64> + '_ {
        self.range(self.lo, self.hi)
    }
    /// 最早的一个和它的应到时刻。
    pub fn first(&self) -> Option<(u64, f64)> {
        let sid = self.next(self.lo, self.hi)?;
        Some((sid, self.since[self.cell(sid)]))
    }
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use wwg_base::Rng;

    /// 与树形表逐步对照，编号跨过环的末尾多次。
    #[test]
    fn gaps_match_tree() {
        let (mut g, mut tree, mut rng, mut hi) = (Gaps::default(), BTreeMap::new(), Rng(5), 0u64);
        for step in 0..400_000u64 {
            let t = step as f64;
            if rng.next() % 3 == 0 {
                let n = rng.next() % 9;
                for s in hi..hi + n {
                    tree.insert(s, t);
                }
                hi += n;
                g.grow(hi, t);
            } else if rng.next() % 4 == 0 {
                g.skip();
                hi += 1;
            }
            let back = rng.next() % 300;
            let sid = hi.saturating_sub(back);
            assert_eq!(g.remove(sid).map(|x| x.0), tree.remove(&sid));
            let span = if step % 100_000 < 50_000 { 5000 } else { 300 };
            while tree.keys().next().is_some_and(|s| s + span < hi) {
                let s = tree.pop_first().unwrap().0;
                assert!(g.remove(s).is_some());
            }
            assert_eq!(g.len(), tree.len());
            if step % 97 == 0 {
                let a = hi.saturating_sub(rng.next() % 700);
                let b = a + rng.next() % 300;
                assert!(g.range(a, b).eq(tree.range(a..b).map(|x| *x.0)));
                assert!(g.iter().eq(tree.keys().copied()));
            }
        }
        for s in g.iter().collect::<Vec<_>>() {
            g.remove(s);
        }
        g.shrink();
        assert!(g.is_empty() && g.since.len() == FIRST);
        g.grow(hi + 10 * MOST as u64, 1.0);
        assert_eq!((g.len(), g.next(0, u64::MAX)), (MOST, Some(hi + 9 * MOST as u64)));
        assert!(hi > 2 * MOST as u64);
    }
}
