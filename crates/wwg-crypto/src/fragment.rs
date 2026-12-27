//! 握手消息的分片。消息切成 k 个等长源符号，另加 GF(2⁸) 随机线性冗余符号，
//! 任意 k 个线性独立的符号即可还原；每个符号单独加密成一个数据报。
use crate::hash::{Key, Prk};
use crate::header::{BLIND, HEAD, head, mask_for};
use crate::{Aead, Cipher, Mask, NodeId, TAG};
use std::sync::Arc;
use wwg_base::{Rng, random, random_below};
use wwg_fec::gf;

/// 握手消息的长度上限。
pub(crate) const MESSAGE_MAX: usize = 8192;
/// 接受的最大分片数。自己发送时最多为 9。
pub(crate) const K_MAX: u8 = 16;
/// 握手时还不知道路径 MTU：IPv6 保证的 1280，减去 IP 头 40、UDP 头 8 和中继头 8。
pub(crate) const DATAGRAM_MAX: usize = 1224;
const SALT: usize = 16;
/// 头、盐、消息总长、符号长、标签。
pub(crate) const OVERHEAD: usize = HEAD + SALT + 4 + TAG;
/// 随机填充的上限。
const PAD: usize = 256;

/// 一个符号由各源符号怎样组合而成。
fn coefficients(number: u32, symbol: u8, k: u8) -> impl Iterator<Item = u8> {
    let mut rng = Rng((number as u64) << 8 | symbol as u64);
    (0..k).map(move |i| if symbol < k { (symbol == i) as u8 } else { (rng.next() % 255 + 1) as u8 })
}

/// 发给谁，用哪一把 NOK。
#[derive(Clone)]
pub(crate) struct Route {
    pub nok: Key,
    pub to: NodeId,
    pub cipher: Cipher,
}
impl Route {
    /// 还不知道对方是谁。
    pub fn blind(nok: &Key) -> Route {
        Route { nok: nok.clone(), to: BLIND.0, cipher: BLIND.1 }
    }
}

/// 一条消息的各个符号共用的部分。
struct Shared {
    route: Route,
    response: bool,
    number: u32,
    total: usize,
    k: u8,
    size: usize,
    /// 填充长度的范围，见 [`Sender::padded`]。
    pad: (usize, usize),
    prk: Prk,
    mask: Mask,
}

/// 一个还没有加密的符号。每次 [`Piece::seal`] 都换新的盐和填充，
/// 同一个符号发往几个地址时，线上看不出它们有什么关系。
#[derive(Clone)]
pub struct Piece {
    of: Arc<Shared>,
    symbol: u8,
    data: Arc<[u8]>,
}
impl Piece {
    /// 加密成一个数据报。
    pub fn seal(&self) -> Vec<u8> {
        let Shared { ref route, response, number, total, k, size, pad: (least, most), ref prk, ref mask } = *self.of;
        let pad = least + random_below((most - least) as u64 + 1) as usize;
        let mut plain = vec![0; 4 + size + pad];
        plain[..2].copy_from_slice(&(total as u16).to_be_bytes());
        plain[2..4].copy_from_slice(&(size as u16).to_be_bytes());
        plain[4..4 + size].copy_from_slice(&self.data);
        let head = head(0, response as u8, (number as u64) << 16 | (self.symbol as u64) << 8 | k as u64);
        let mut out = vec![0; HEAD + SALT + plain.len() + TAG];
        random(&mut out[HEAD..HEAD + SALT]);
        let (front, body) = out.split_at_mut(HEAD + SALT);
        let key = symbol_key(prk, &route.to, &front[HEAD..]);
        Aead::new(route.cipher, &key.0).seal(&[0; 12], &head.to_be_bytes(), &plain, body);
        let mask = mask.mask(body.last_chunk().expect("末尾是标签"));
        front[..HEAD].copy_from_slice(&(head ^ mask).to_be_bytes());
        out
    }
}
impl std::fmt::Debug for Piece {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Piece({}/{})", self.symbol, self.of.k)
    }
}

/// 一条正在发送的消息，可以不断产生新的符号。
pub(crate) struct Sender {
    of: Arc<Shared>,
    /// 消息，补零到 k·size。
    text: Vec<u8>,
    /// 下一个符号号，到 256 为止。
    next: u16,
}
impl Sender {
    /// 分片数在够用的最小值上随机加 0 到 2，外形因此不固定。
    pub fn new(route: Route, number: u32, response: bool, text: Vec<u8>) -> Sender {
        let k = Sender::pieces(&text);
        Sender::split(route, number, response, text, k)
    }
    /// 填充到接近上限：对方只能回三倍的字节，索取公钥的请求必须够长。
    pub fn padded(route: Route, number: u32, text: Vec<u8>) -> Sender {
        let k = Sender::pieces(&text);
        let room = DATAGRAM_MAX - OVERHEAD - text.len().div_ceil(k);
        Sender::build(route, number, false, text, k, (room.saturating_sub(64), room))
    }
    /// 指定分片数。
    pub fn split(route: Route, number: u32, response: bool, text: Vec<u8>, k: usize) -> Sender {
        let room = DATAGRAM_MAX - OVERHEAD - text.len().div_ceil(k);
        Sender::build(route, number, response, text, k, (0, room.min(PAD)))
    }
    fn pieces(text: &[u8]) -> usize {
        text.len().div_ceil(DATAGRAM_MAX - OVERHEAD) + random_below(3) as usize
    }
    /// pad 是填充长度的范围。
    pub fn build(route: Route, number: u32, response: bool, mut text: Vec<u8>, k: usize, pad: (usize, usize)) -> Sender {
        let total = text.len();
        assert!((1..=MESSAGE_MAX).contains(&total));
        let size = total.div_ceil(k);
        text.resize(k * size, 0);
        let (prk, mask) = (Prk::new(&route.nok.0), mask_for(&route.nok, &route.to, route.cipher));
        Sender { of: Arc::new(Shared { route, response, number, total, k: k as u8, size, pad, prk, mask }), text, next: 0 }
    }
    pub fn route(&self) -> &Route {
        &self.of.route
    }
    pub fn number(&self) -> u32 {
        self.of.number
    }
    pub fn text(&self) -> &[u8] {
        &self.text[..self.of.total]
    }
    pub fn k(&self) -> usize {
        self.of.k as usize
    }
    /// 一个数据报最长多少字节。
    pub fn largest(&self) -> usize {
        OVERHEAD + self.of.size + self.of.pad.1
    }
    /// 下一个符号；256 个都用完时为 None。
    pub fn next(&mut self) -> Option<Piece> {
        let symbol = u8::try_from(self.next).ok()?;
        self.next += 1;
        let mut data = vec![0; self.of.size];
        for (source, c) in self.text.chunks(self.of.size).zip(coefficients(self.of.number, symbol, self.of.k)) {
            gf().mul_add(&mut data, source, c);
        }
        Some(Piece { of: self.of.clone(), symbol, data: data.into() })
    }
}

fn symbol_key(nok: &Prk, to: &NodeId, salt: &[u8]) -> Key {
    let mut key = Key([0; 32]);
    nok.expand("hs", &[&to.0, salt], &mut key.0);
    key
}

/// 收到的一个符号。
pub(crate) struct Symbol<'a> {
    /// 盐的前 8 字节，用来识别重放。
    pub salt: u64,
    pub number: u32,
    pub symbol: u8,
    pub k: u8,
    pub total: usize,
    pub data: &'a [u8],
}
impl<'a> Symbol<'a> {
    /// 解密并检查各项长度，因此还原一条消息最多占用约 8 KB。
    pub fn open(nok: &Prk, (to, cipher): (NodeId, Cipher), response: bool, (number, symbol, k): (u32, u8, u8), datagram: &'a mut [u8]) -> Option<Symbol<'a>> {
        if datagram.len() <= OVERHEAD || !(1..=K_MAX).contains(&k) {
            return None;
        }
        let head = head(0, response as u8, (number as u64) << 16 | (symbol as u64) << 8 | k as u64);
        let (front, body) = datagram.split_at_mut(HEAD + SALT);
        let key = symbol_key(nok, &to, &front[HEAD..]);
        let n = Aead::new(cipher, &key.0).open(&[0; 12], &head.to_be_bytes(), body)?;
        let (lens, rest) = body[..n].split_first_chunk::<4>()?;
        let total = u16::from_be_bytes([lens[0], lens[1]]) as usize;
        let size = u16::from_be_bytes([lens[2], lens[3]]) as usize;
        let whole = size * k as usize;
        if total == 0 || total > MESSAGE_MAX || whole < total || whole > MESSAGE_MAX + K_MAX as usize {
            return None;
        }
        let salt = u64::from_be_bytes(*front[HEAD..].first_chunk()?);
        Some(Symbol { salt, number, symbol, k, total, data: rest.get(..size)? })
    }
}

/// 一条消息的重组状态：系数矩阵保持行最简形，每行为 k 个系数后接符号内容。
pub(crate) struct Joint {
    k: usize,
    size: usize,
    total: usize,
    rows: Vec<Vec<u8>>,
    /// 见过的符号号。
    pub seen: Seen,
}
impl Joint {
    pub fn new(s: &Symbol) -> Joint {
        Joint { k: s.k as usize, size: s.data.len(), total: s.total, rows: vec![], seen: Seen::default() }
    }
    /// 尺寸相同才可能属于同一条消息。
    pub fn fits(&self, s: &Symbol) -> bool {
        self.k == s.k as usize && self.size == s.data.len() && self.total == s.total
    }
    /// 加入一个符号，凑齐时返回消息。重复或线性相关的符号不改变状态。
    pub fn add(&mut self, s: &Symbol) -> Option<Vec<u8>> {
        if !self.seen.insert(s.symbol) {
            return None;
        }
        let gf = gf();
        let mut row: Vec<u8> = coefficients(s.number, s.symbol, s.k).chain(s.data.iter().copied()).collect();
        for r in &self.rows {
            let c = row[pivot(r)];
            gf.mul_add(&mut row, r, c);
        }
        let p = pivot(&row);
        if p >= self.k {
            return None;
        }
        let inv = gf.inv(row[p]);
        gf.scale(&mut row, inv);
        for r in &mut self.rows {
            let c = r[p];
            gf.mul_add(r, &row, c);
        }
        self.rows.push(row);
        if self.rows.len() < self.k {
            return None;
        }
        self.rows.sort_unstable_by_key(|r| pivot(r));
        let mut text = self.rows.iter().flat_map(|r| &r[self.k..]).copied().collect::<Vec<u8>>();
        text.truncate(self.total);
        Some(text)
    }
}
/// 第一个非零系数的位置。
fn pivot(row: &[u8]) -> usize {
    row.iter().position(|&c| c != 0).unwrap_or(row.len())
}

/// 256 个符号号的集合。
#[derive(Clone, Copy, Default)]
pub(crate) struct Seen([u64; 4]);
impl Seen {
    /// 原来没有时返回 true。
    pub fn insert(&mut self, i: u8) -> bool {
        let (w, b) = (&mut self.0[i as usize / 64], 1 << (i % 64));
        let new = *w & b == 0;
        *w |= b;
        new
    }
    /// 最大的符号号以内是否有缺的，即路上丢过包。
    pub fn gaps(&self) -> bool {
        let count: u32 = self.0.iter().map(|w| w.count_ones()).sum();
        (0..=255u8).rev().find(|&i| self.0[i as usize / 64] >> (i % 64) & 1 == 1).is_some_and(|top| top as u32 >= count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::unhex;

    const NOK: Key = Key([1; 32]);
    fn route() -> Route {
        Route { nok: NOK, to: NodeId([5; 32]), cipher: Cipher::Aes }
    }
    /// 测试里直接去掉掩码。
    fn fields(d: &[u8], r: &Route) -> (bool, (u32, u8, u8)) {
        let h = u64::from_be_bytes(*d.first_chunk().unwrap()) ^ mask_for(&r.nok, &r.to, r.cipher).mask(d.last_chunk().unwrap());
        assert_eq!(h >> 41, 0);
        (h >> 40 & 1 == 1, ((h >> 16) as u32 & 0xff_ffff, (h >> 8) as u8, h as u8))
    }
    fn message(n: usize) -> Vec<u8> {
        let mut m = vec![0; n];
        random(&mut m);
        m
    }

    /// 由另一份按 design.md 独立写成的 Python 实现生成：一个源符号，一个冗余符号。
    #[test]
    fn symbol_vectors() {
        let r = route();
        let mut joint = None;
        let mut text = None;
        for (symbol, wire) in [
            (1, "cf38c33b63d3da8796bb7be42d4f8ab49a4f5db7a5366d227258216dae70706332f236972a474abc1ef10ceeda41ca5f9d2a5effbf1dca11c1"),
            (
                7,
                "093ea63ebf0a1c09bee6613a1514b712da99416f6f6b72bf6a8e8227c38d49fe570b7641fab9b3818363916d0f8cfed40fc1a769603d0f5917b8f01cce6ca5cb1478c7d27ca5a1e672243f3aa8738b6238cd265b70",
            ),
        ] {
            let mut d = unhex(wire);
            let (response, f) = fields(&d, &r);
            assert_eq!((response, f), (false, (0x12_3456, symbol, 2)));
            let s = Symbol::open(&Prk::new(&NOK.0), (r.to, r.cipher), response, f, &mut d).unwrap();
            text = joint.get_or_insert_with(|| Joint::new(&s)).add(&s);
        }
        assert_eq!(text.unwrap(), (0..10).collect::<Vec<u8>>());
    }
    #[test]
    fn any_k_symbols_suffice() {
        let mut rng = Rng(4);
        let mut dependent = 0;
        for n in [1, 2, 17, 1180, 1181, 2361, 3545, 8192].repeat(12) {
            let msg = message(n);
            let r = Route { cipher: if rng.below(2) == 0 { Cipher::Aes } else { Cipher::ChaCha }, ..route() };
            let mut s = Sender::new(r.clone(), rng.below(1 << 24) as u32, false, msg.clone());
            assert!(s.k() >= n.div_ceil(1180) && s.k() <= n.div_ceil(1180) + 2);
            let mut all: Vec<Vec<u8>> = (0..s.k() * 3 + 4).map(|_| s.next().unwrap().seal()).collect();
            assert!(all.iter().all(|d| d.len() <= s.largest() && d.len() <= DATAGRAM_MAX));
            let (mut joint, mut used) = (None, 0);
            loop {
                let mut d = all.swap_remove(rng.below(all.len() as u64) as usize);
                let (response, f) = fields(&d, &r);
                let sym = Symbol::open(&Prk::new(&NOK.0), (r.to, r.cipher), response, f, &mut d).unwrap();
                let j = joint.get_or_insert_with(|| Joint::new(&sym));
                assert!(j.fits(&sym));
                used += 1;
                if let Some(x) = j.add(&sym) {
                    assert_eq!(x, msg);
                    break;
                }
                assert!(j.add(&sym).is_none(), "重复的符号不起作用");
            }
            dependent += used - s.k();
        }
        assert!(dependent <= 5, "线性相关的概率约为 1/255，实际多用了 {dependent} 个");
    }
    #[test]
    fn symbols_run_out() {
        let mut s = Sender::new(route(), 1, true, vec![7]);
        // 每个符号的盐都是新的，全零的 Nonce 因此不会用两次同一把密钥。
        let salts: std::collections::HashSet<Vec<u8>> = (0..300).filter_map(|_| s.next()).map(|p| p.seal()[HEAD..HEAD + SALT].to_vec()).collect();
        assert_eq!(salts.len(), 256);
        let mut s = Sender::padded(route(), 1, vec![5]);
        assert!((0..50).all(|_| (DATAGRAM_MAX - 64..=DATAGRAM_MAX).contains(&s.next().unwrap().seal().len())));
    }
    #[test]
    fn tampered_or_malformed() {
        let r = route();
        let prk = Prk::new(&NOK.0);
        let d = Sender::new(r.clone(), 9, false, message(3000)).next().unwrap().seal();
        let (response, f) = fields(&d, &r);
        let open = |to: NodeId, response, f, d: &[u8]| Symbol::open(&prk, (to, Cipher::Aes), response, f, &mut d.to_vec()).is_some();
        assert!(open(r.to, response, f, &d));
        assert!(!open(NodeId([6; 32]), response, f, &d));
        assert!(!open(r.to, !response, f, &d));
        assert!(!open(r.to, response, (f.0, f.1 + 1, f.2), &d));
        for i in [8, 23, 24, 100, d.len() - 1] {
            let mut bad = d.clone();
            bad[i] ^= 4;
            assert!(!open(r.to, response, f, &bad));
        }
        for n in 0..d.len() {
            assert!(!open(r.to, response, f, &d[..n]));
        }
        // 持有 NOK 的恶意成员可以写任意的长度字段。
        let forge = |total: u16, size: u16, k: u8, len: usize| {
            let mut plain = vec![1; 4 + len];
            plain[..2].copy_from_slice(&total.to_be_bytes());
            plain[2..4].copy_from_slice(&size.to_be_bytes());
            let mut d = vec![0; HEAD + SALT + plain.len() + TAG];
            let key = symbol_key(&prk, &r.to, &[0; SALT]);
            Aead::new(Cipher::Aes, &key.0).seal(&[0; 12], &head(0, 0, k as u64).to_be_bytes(), &plain, &mut d[HEAD + SALT..]);
            open(r.to, false, (0, 0, k), &d)
        };
        assert!(forge(1000, 500, 2, 500) && forge(999, 500, 2, 700) && forge(1, 1, 16, 1));
        assert!(!forge(1000, 499, 2, 500) && !forge(1000, 500, 2, 499));
        assert!(!forge(0, 0, 1, 100) && !forge(0, 5, 1, 100) && !forge(100, 0, 2, 100));
        assert!(!forge(8193, 1024, 9, 1400) && !forge(1, 1400, 16, 1400) && !forge(65535, 65535, 16, 1400));
    }
    #[test]
    fn seen_set() {
        let mut s = Seen::default();
        assert!(!s.gaps());
        for i in 0..70 {
            assert!(s.insert(i) && !s.insert(i) && !s.gaps());
        }
        assert!(s.insert(255) && s.gaps());
    }
}
