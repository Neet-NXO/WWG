//! 启用控制台之后，每台设备只收到自己的一份：它看得见的成员，加上它的视图。
//! 全部设备的份合成一棵散列树，每个版本只签一次树根；设备用自己那份和沿途另一侧的散列算出树根来核对。
//! 编号算在叶子里，所以别人的一份拿来也对不上。
use crate::map::Map;
use crate::view::View;
use std::collections::HashMap;
use std::sync::Arc;
use wwg_crypto::{NodeId, hash};

type Hash = [u8; 32];

/// 看得见的成员相同的设备共用一份。
pub(crate) struct Set {
    /// 按编号排序；视图里用次序称呼成员。
    pub ids: Vec<NodeId>,
    pub key: Hash,
    /// 全部成员记录的散列。
    seen: Hash,
}
impl Set {
    pub fn has(&self, id: &NodeId) -> bool {
        self.ids.binary_search(id).is_ok()
    }
}
/// 一组成员的散列，用来比较两边看得见的是不是同一些。
pub(crate) fn key_of<'a>(ids: impl Iterator<Item = &'a NodeId>) -> Hash {
    hash(&std::iter::once(&b"seen"[..]).chain(ids.map(|id| &id.0[..])).collect::<Vec<_>>())
}
pub(crate) fn text_key(view: &str) -> Hash {
    hash(&[b"view", view.as_bytes()])
}
pub(crate) fn records<'a>(digests: impl Iterator<Item = &'a Hash>) -> Hash {
    hash(&std::iter::once(&b"records"[..]).chain(digests.map(|d| &d[..])).collect::<Vec<_>>())
}
fn leaf(id: &NodeId, records: &Hash, view: &Hash) -> Hash {
    hash(&[b"sheet", &id.0, records, view])
}
/// 两侧排过序再合并，核对时不必知道自己在哪一侧。
fn pair(a: &Hash, b: &Hash) -> Hash {
    hash(&[b"pair", a.min(b), a.max(b)])
}
/// 由自己的一份和沿途的散列算出树根。
pub(crate) fn root_of(id: &NodeId, records: &Hash, view: &str, path: &[u8]) -> Hash {
    path.as_chunks::<32>().0.iter().fold(leaf(id, records, &text_key(view)), |a, b| pair(&a, b))
}

pub(crate) struct Sheet {
    id: NodeId,
    pub set: Arc<Set>,
    /// 视图的 JSON，和它的散列。
    pub view: Arc<str>,
    pub key: Hash,
}
/// 某个版本的全部份。
pub(crate) struct Sheets {
    /// 按编号排序。
    list: Vec<Sheet>,
    /// 散列树：第一层是各份的叶子，最后一层只有树根。落单的直接升到上一层。
    tree: Vec<Vec<Hash>>,
    pub sig: Vec<u8>,
}
impl Sheets {
    /// old 是上一个版本的；其后视图没有换过时，成员没有变的那些份不必重写。
    pub fn new(map: &Map, views: &HashMap<NodeId, View>, old: Option<Sheets>) -> Sheets {
        let ms = map.members();
        let index: HashMap<NodeId, usize> = ms.iter().enumerate().map(|(i, m)| (m.id, i)).collect();
        // 中继要认得每个可能用它的人，大家也都要认得它；借用地址的双方是单独点名批准的。
        let mut always = vec![vec![]; ms.len()];
        let relays: Vec<usize> = (0..ms.len()).filter(|i| ms[*i].relay).collect();
        for (i, m) in ms.iter().enumerate() {
            for j in m.loans.iter().filter_map(|l| index.get(&l.via)) {
                always[i].push(*j);
                always[*j].push(i);
            }
        }
        let mut sets: HashMap<Vec<u64>, Arc<Set>> = HashMap::new();
        let closed = View::closed();
        let mut list = Vec::with_capacity(ms.len());
        for (i, m) in ms.iter().enumerate() {
            let view = views.get(&m.id).unwrap_or(&closed);
            let bits = visible(view, m.relay, ms.len(), &index, relays.iter().chain(&always[i]).chain([&i]));
            let set = sets.entry(bits).or_insert_with_key(|bits| {
                let on = |i: &usize| bits[i / 64] >> (i % 64) & 1 != 0;
                let ids: Vec<NodeId> = (0..ms.len()).filter(on).map(|i| ms[i].id).collect();
                let seen = records((0..ms.len()).filter(on).map(|i| &map.digests()[i]));
                Arc::new(Set { key: key_of(ids.iter()), ids, seen })
            });
            let same = old.as_ref().and_then(|o| o.get(&m.id)).filter(|o| o.set.key == set.key);
            let (view, key) = same.map(|o| (o.view.clone(), o.key)).unwrap_or_else(|| {
                let short = view.rename(|id| set.ids.binary_search(id).ok().map(|i| i as u32));
                let text = serde_json::to_string(&short).expect("视图总能写成 JSON");
                let key = text_key(&text);
                (text.into(), key)
            });
            list.push(Sheet { id: m.id, set: set.clone(), view, key });
        }
        let mut tree = vec![list.iter().map(|s| leaf(&s.id, &s.set.seen, &s.key)).collect::<Vec<_>>()];
        while tree.last().is_some_and(|l| l.len() > 1) {
            let low = tree.last().expect("至少有一层");
            tree.push(low.chunks(2).map(|c| if let [a, b] = c { pair(a, b) } else { c[0] }).collect());
        }
        Sheets { list, tree, sig: vec![] }
    }
    pub fn root(&self) -> Hash {
        self.tree.last().and_then(|l| l.first()).copied().unwrap_or_default()
    }
    fn find(&self, id: &NodeId) -> Option<usize> {
        self.list.binary_search_by(|s| s.id.cmp(id)).ok()
    }
    pub fn get(&self, id: &NodeId) -> Option<&Sheet> {
        self.find(id).map(|i| &self.list[i])
    }
    /// 从某台设备的叶子到树根，沿途另一侧的散列。
    pub fn path(&self, id: &NodeId) -> Vec<u8> {
        let mut at = self.find(id).unwrap_or(0);
        let mut out = vec![];
        for level in &self.tree {
            out.extend(level.get(at ^ 1).into_iter().flatten());
            at /= 2;
        }
        out
    }
}

/// 看得见的成员，每个占一位。
fn visible<'a>(v: &View, all: bool, n: usize, index: &HashMap<NodeId, usize>, extra: impl Iterator<Item = &'a usize>) -> Vec<u64> {
    let (list, rest) = match &v.peers {
        crate::view::Who::Only(l) => (l, false),
        crate::view::Who::AllBut(l) => (l, true),
    };
    let mut bits = vec![if rest || all { u64::MAX } else { 0 }; n.div_ceil(64)];
    if !all {
        for i in list.iter().filter_map(|id| index.get(id)) {
            let bit = 1 << (i % 64);
            if rest { bits[i / 64] &= !bit } else { bits[i / 64] |= bit }
        }
    }
    extra.for_each(|i| bits[i / 64] |= 1 << (i % 64));
    if let Some(last) = bits.last_mut().filter(|_| !n.is_multiple_of(64)) {
        *last &= (1 << (n % 64)) - 1; // 末尾多出的位清零，否则相同的两组会被当作不同
    }
    bits
}
