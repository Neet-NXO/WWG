//! 解码：把修复包当作线性方程，保持行最简形，解出缺的源包。
use crate::{Gf, Plan, mix};
use wwg_base::Buf;

/// 解码时查询源包的状态。
pub trait Store {
    /// 已经收到或恢复的源符号。
    fn symbol(&self, sid: u64) -> Option<&[u8]>;
    /// 登记为缺、还没有放弃。
    fn missing(&self, sid: u64) -> bool;
}

/// 行最简形里，首尾相接的窗口会把后面各行的尾巴并进前面的行。冗余够用时每行只有十几个未知数；
/// 冗余不足，或者对端有意为之，才会越并越长。以下几个上限把计算和内存封顶，放弃的由重传补齐。
///
/// 一个方程的编号最多横跨多少。
const WIDE: usize = 1 << 14;
/// 全部方程的系数一共占多少字节。
const TOTAL: usize = 1 << if wwg_base::SMALL { 20 } else { 22 };
/// 加入一个方程，合并系数时最多算多少字节。用向量指令每微秒能算一万字节以上。
const WORK: usize = 1 << 21;
/// 两次 [`Decoder::prune`] 之间，代入源包最多算多少字节。
const HURRY: usize = 1 << 24;

/// 一个方程。系数按编号密集存放，已经知道的源包那一格是 0：合并两个方程就是把两段字节相加，
/// 与处理数据用同一套向量指令，比逐项对照编号快一个数量级。
struct Row {
    /// 主元，即编号最小的未知数，系数为 1。
    first: u64,
    /// 从主元起各编号的系数，末尾一格不为 0。
    co: Vec<u8>,
    d: Buf,
}
impl Row {
    /// 这个编号的系数，不含它时为 0。
    fn at(&self, sid: u64) -> u8 {
        sid.checked_sub(self.first).and_then(|k| self.co.get(k as usize)).map_or(0, |&c| c)
    }
    /// 系数加上 c 倍的 r；r 的主元不早于自己的。
    fn merge(&mut self, gf: &Gf, r: &Row, c: u8) {
        let k = (r.first - self.first) as usize;
        if self.co.len() < k + r.co.len() {
            self.co.resize(k + r.co.len(), 0);
        }
        gf.mul_add(&mut self.co[k..], &r.co, c);
    }
    /// 去掉两头的 0；没有未知数时变成空的。
    fn trim(&mut self) {
        let end = self.co.iter().rposition(|&c| c != 0).map_or(0, |i| i + 1);
        self.co.truncate(end);
        let lead = self.co.iter().position(|&c| c != 0).unwrap_or(0);
        if lead > 0 {
            self.co.drain(..lead);
            self.first += lead as u64;
        }
    }
}

/// 加入一个修复包的结果。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Added {
    /// 带来了新的信息。
    Useful,
    /// 窗口里不缺包，或者与已有方程重复。
    Useless,
    /// 含有已经放弃的包，无法使用。
    Dead,
    /// 要合并的方程太多或太长，不值得算。
    Heavy,
}

#[derive(Default)]
pub struct Decoder {
    rows: Vec<Row>,
    /// 恢复出的源符号，由调用者取走并登记。
    pub solved: Vec<(u64, Buf)>,
    /// 恢复内容不合格式的次数。对端实现有误才会出现，内容直接丢弃。
    pub bad: u64,
    /// 触到上限而放弃的方程数。
    pub over: u64,
    spent: usize, // 上次 prune 之后，代入源包算了多少字节
    top: u64,     // 各方程里的编号都不超过它
}

impl Decoder {
    pub fn len(&self) -> usize {
        self.rows.len()
    }
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// 加入一个修复包，d 是编码符号。
    pub fn add(&mut self, gf: &Gf, store: &impl Store, plan: Plan, d: Buf) -> Added {
        let Some(first) = plan.first() else { return Added::Useless };
        // 把已经有的源包减去，剩下的才是未知数。
        let mut list: Vec<(&[u8], u8)> = vec![];
        let mut row = Row { first, co: vec![], d };
        for (x, c) in mix(plan) {
            if let Some(k) = store.symbol(x) {
                list.push((k, c));
            } else if store.missing(x) {
                if row.co.is_empty() {
                    row.first = x;
                    row.co.reserve((plan.e - x) as usize + 1);
                }
                row.co.resize((x - row.first) as usize, 0);
                row.co.push(c);
            } else {
                return Added::Dead;
            }
        }
        self.insert(gf, row, list).0
    }

    /// 收到真实源包后，把它代入含有该未知数的方程。store 里必须已经能查到它。
    /// 它不是主元的方程，直接减去即可，不必重新消元；是主元的方程最多一个，取出来重新加入。
    pub fn learned(&mut self, gf: &Gf, store: &impl Store, sid: u64) {
        // 刚迟到一会儿的包多半比各方程都新，不必逐个查找。
        if self.rows.is_empty() || sid > self.top {
            return;
        }
        let Some(sym) = store.symbol(sid) else { return };
        self.spent += 64 * self.rows.len();
        let (mut i, mut again) = (0, None);
        while i < self.rows.len() {
            let row = &mut self.rows[i];
            let c = row.at(sid);
            if c != 0 {
                self.spent += sym.len();
                axpy(gf, &mut row.d, sym, c);
                let k = (sid - row.first) as usize;
                row.co[k] = 0;
                if k == 0 {
                    again = Some(self.rows.swap_remove(i));
                    continue;
                }
                row.trim();
                if row.co.len() == 1 {
                    let row = self.rows.swap_remove(i);
                    self.finish(row);
                    continue;
                }
            }
            i += 1;
        }
        if let Some(mut row) = again {
            row.trim();
            self.spent += self.insert(gf, row, vec![]).1;
        }
        if self.spent > HURRY {
            // 收包时没有别的时间限制，不能让代入把线程占满。
            self.over += self.rows.len() as u64;
            self.clear();
        }
    }

    /// 只剩一个未知数的方程就是恢复出的源包。
    /// 行最简形里它不出现在别的方程中，所以不必再代入。
    fn finish(&mut self, r: Row) {
        let mut d = r.d;
        let len = 2 + d.first_chunk::<2>().map_or(usize::MAX - 2, |x| u16::from_be_bytes(*x) as usize);
        if len > d.len() || d[len..].iter().any(|&x| x != 0) {
            self.bad += 1;
            return;
        }
        d.resize(len);
        self.solved.push((r.first, d));
    }

    /// 加入一个方程，known 是还要从数据里减去的源包。返回结果，以及算了多少字节。
    fn insert(&mut self, gf: &Gf, mut row: Row, known: Vec<(&[u8], u8)>) -> (Added, usize) {
        if row.co.is_empty() {
            return (Added::Useless, 0); // 窗口内已经不缺包，不必计算
        }
        // 先只算系数：已有方程的主元互不出现在别的方程里，所以各消元系数就是原系数。
        // 消完没有剩余未知数，说明这个修复包带不来新信息，不必读写数据，省下一半以上的解码算力。
        let (mut steps, mut end) = (0, row.first + row.co.len() as u64);
        let used: Vec<(&Row, u8)> = self.rows.iter().map(|r| (r, row.at(r.first))).filter(|x| x.1 != 0).collect();
        for (r, _) in &used {
            steps += r.co.len();
            end = end.max(r.first + r.co.len() as u64);
        }
        // 一眼就能看出太费的，一步都不走；否则对端可以反复让这里白算。
        if steps > WORK || end - row.first > WIDE as u64 {
            self.over += 1;
            return (Added::Heavy, 0);
        }
        for &(r, c) in &used {
            row.merge(gf, r, c);
        }
        row.trim();
        if row.co.is_empty() {
            return (Added::Useless, steps);
        }
        // 主元化为 1 的倍数并入各个系数，数据只需合并一遍。
        let inv = gf.inv(row.co[0]);
        gf.scale(&mut row.co, inv);
        let old = std::mem::take(&mut row.d);
        let mut list: Vec<(&[u8], u8)> = known;
        list.extend(used.iter().map(|&(r, c)| (&r.d[..], c)));
        list.push((&old, 1));
        list.iter_mut().for_each(|x| x.1 = gf.mul(x.1, inv));
        let len = list.iter().map(|x| x.0.len()).max().unwrap_or(0);
        row.d.resize(len);
        gf.mul_add_many(&mut row.d, &list);
        let (pivot, end) = (row.first, row.first + row.co.len() as u64);
        self.top = self.top.max(end - 1);
        steps += len * list.len();
        for i in (0..self.rows.len()).rev() {
            let r = &mut self.rows[i];
            let c = r.at(pivot);
            if c == 0 {
                continue;
            }
            steps += row.co.len() + len;
            if steps <= 2 * WORK && end - r.first <= WIDE as u64 {
                r.merge(gf, &row, c);
                r.trim();
                axpy(gf, &mut r.d, &row.d, c);
            } else {
                self.rows.swap_remove(i);
                self.over += 1;
            }
        }
        self.rows.push(row);
        let mut i = 0;
        while i < self.rows.len() {
            if self.rows[i].co.len() == 1 {
                let row = self.rows.swap_remove(i);
                self.finish(row);
            } else {
                i += 1;
            }
        }
        self.fit();
        (Added::Useful, steps)
    }

    /// 系数一共占多少字节。按申请到的容量算，才是真正占用的内存。
    fn size(&self) -> usize {
        self.rows.iter().map(|r| r.co.capacity()).sum()
    }
    /// 系数太多时丢弃主元最早的方程：它们最长，缺的包多半也已经在重传。
    fn fit(&mut self) {
        let mut size = self.size();
        while size > TOTAL {
            let i = (0..self.rows.len()).min_by_key(|&i| self.rows[i].first).unwrap();
            size -= self.rows.swap_remove(i).co.capacity();
            self.over += 1;
        }
    }

    /// 丢弃主元早于 floor 的方程，并只留最新的 most 个。每轮收包之后调用一次。
    /// 解码量随方程数平方增长；长时间中断后多出来的交给重传。
    pub fn prune(&mut self, floor: u64, most: usize) {
        self.spent = 0;
        self.rows.retain(|r| r.first >= floor);
        if self.rows.len() > most {
            self.rows.sort_unstable_by_key(|r| std::cmp::Reverse(r.first));
            self.rows.truncate(most);
        }
    }
    pub fn clear(&mut self) {
        (self.rows, self.spent, self.top) = (vec![], 0, 0);
    }
}

fn axpy(gf: &Gf, d: &mut Buf, s: &[u8], c: u8) {
    if d.len() < s.len() {
        d.resize(s.len());
    }
    gf.mul_add(d, s, c);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{encode, gf};
    use std::collections::BTreeMap;
    use wwg_base::Rng;

    struct Book(BTreeMap<u64, Vec<u8>>);
    impl Store for Book {
        fn symbol(&self, sid: u64) -> Option<&[u8]> {
            self.0.get(&sid).map(|x| &x[..])
        }
        fn missing(&self, sid: u64) -> bool {
            !self.0.contains_key(&sid)
        }
    }
    fn sym(sid: u64) -> Vec<u8> {
        let mut r = Rng(sid);
        [0, 6].into_iter().chain((0..6).map(|_| r.next() as u8)).collect()
    }

    /// 窗口首尾相接，每个窗口缺 153 个：不加限制时，最老的方程会长到几万项。
    #[test]
    fn chained_windows_stay_small() {
        const STEP: u64 = 511;
        let (gf, mut dec) = (gf(), Decoder::default());
        // 相邻窗口共用的那一个总是缺着，把它们串起来。
        let lost = |sid: u64| sid % STEP < 153;
        let mut book = Book((0..300 * STEP).filter(|&x| !lost(x)).map(|x| (x, sym(x))).collect());
        let all: BTreeMap<u64, Vec<u8>> = (0..300 * STEP).map(|x| (x, sym(x))).collect();
        let mut rng = Rng(1);
        for round in 0..3 {
            for k in 0..240 {
                let plan = Plan { seed: rng.next() >> 24, e: k * STEP + 511, w: 512, stride: 1, gap: 1 };
                let mut out = vec![];
                encode(gf, plan, |i| &all[&i][..], &mut out);
                let mut d = Buf::new();
                d.extend_from_slice(&out);
                dec.add(gf, &book, plan, d);
                assert!(dec.size() <= TOTAL && dec.rows.iter().all(|r| r.co.len() <= WIDE), "{round} {k}");
            }
        }
        assert!(dec.len() > 50 && dec.over > 0, "{} {}", dec.len(), dec.over);
        // 放弃一部分方程，不影响其余的解出正确内容。
        let mut fixed = 0;
        for sid in (0..240 * STEP).filter(|&x| lost(x)) {
            if book.missing(sid) {
                book.0.insert(sid, sym(sid));
                dec.learned(gf, &book, sid);
            }
            for (sid, d) in std::mem::take(&mut dec.solved) {
                assert_eq!(d[..], sym(sid));
                fixed += 1;
                book.0.insert(sid, d.to_vec());
            }
            if sid % 100 == 0 {
                dec.prune(0, 480);
            }
        }
        assert!(fixed > 50 && dec.is_empty() && dec.bad == 0, "{fixed} {}", dec.bad);
    }

    /// 两轮之间，代入的计算量有上限。
    #[test]
    fn substitution_is_bounded() {
        let (gf, mut dec) = (gf(), Decoder::default());
        let mut book = Book((150..512).map(|x| (x, sym(x))).collect());
        let fill = |dec: &mut Decoder, book: &Book| {
            for seed in 0..100 {
                let mut d = Buf::new();
                d.extend_from_slice(&sym(seed));
                dec.add(gf, book, Plan { seed, e: 511, w: 512, stride: 1, gap: 1 }, d);
            }
            assert_eq!(dec.len(), 100);
        };
        fill(&mut dec, &book);
        book.0.insert(149, sym(149));
        // 第二次起，方程里都已经没有它，只花查找的时间；次数多了同样要停。
        let mut n = 0;
        while !dec.is_empty() && n < 100_000 {
            dec.learned(gf, &book, 149);
            n += 1;
        }
        assert!(n < 3000 && dec.over == 100, "{n}");
        // 每轮重新计算。
        fill(&mut dec, &book);
        book.0.insert(148, sym(148));
        for _ in 0..1000 {
            (0..10).for_each(|_| dec.learned(gf, &book, 148));
            dec.prune(0, 480);
        }
        assert_eq!(dec.len(), 100);
    }

    /// 逐个补上的恰好都是主元，每次都要重新消元：这部分同样计入上限。
    #[test]
    fn pivots_are_bounded_too() {
        let gf = gf();
        let mut most = 0;
        for (blocks, rows) in [(1, 160), (2, 256), (3, 400), (4, 470)] {
            let end = blocks * 4096;
            let mut dec = Decoder::default();
            // 缺的都落在同一个子码里，方程两两相交，最费时。
            let mut book = Book((0..end).filter(|x| x % 8 != 0).map(|x| (x, sym(x))).collect());
            for k in 0..rows {
                let e = 4088 + k * (end - 4096) / rows / 8 * 8;
                let mut d = Buf::new();
                d.extend_from_slice(&sym(k));
                dec.add(gf, &book, Plan { seed: k, e, w: 512, stride: 8, gap: 4 }, d);
            }
            dec.prune(0, 480);
            assert!(dec.len() > 100, "{}", dec.len());
            for sid in (0..end).step_by(8) {
                book.0.insert(sid, sym(sid));
                dec.learned(gf, &book, sid);
                most = most.max(dec.spent);
                assert!(dec.spent <= HURRY);
            }
        }
        // 超过上限的那一次最多多算一次消元。
        assert!(most > 1 << 20, "{most}");
    }
}
