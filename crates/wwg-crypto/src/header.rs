//! 8 字节的头：接收方索引 23 位 | S 1 位 | PN 40 位，再与掩码异或。
use crate::fragment::K_MAX;
use crate::hash::{Key, Prk};
use crate::{Cipher, Mask, NodeId, TAG};

/// 头的长度。
pub const HEAD: usize = 8;
pub(crate) const INDEX_LIMIT: u32 = 1 << 23;
const PN: u64 = (1 << 40) - 1;

/// 去掉掩码之后的头。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Header {
    /// nok 是所用 NOK 的序号。blind：发送方还不知道我们是谁，收件人按全零的编号计算。
    Handshake {
        nok: usize,
        blind: bool,
        response: bool,
        number: u32,
        symbol: u8,
        k: u8,
    },
    Session {
        index: u32,
        class: u8,
        pn: u64,
    },
    /// 中继头，后面紧跟内层数据报。
    Relay {
        circuit: u32,
        count: u64,
    },
}

/// 头明文。线上的头 = (head ^ mask) 的大端字节。
#[inline]
pub fn head(index: u32, class: u8, pn: u64) -> u64 {
    debug_assert!(index < INDEX_LIMIT && class < 2 && pn < 1 << 40);
    (index as u64) << 41 | (class as u64) << 40 | pn
}

/// 加好掩码的中继头。计数只为让每个头都不同，超出 40 位就回绕。
#[inline]
pub fn relay_head(mask: &Mask, circuit: u32, count: u64, tag: &[u8; TAG]) -> [u8; HEAD] {
    (head(circuit, 0, count & PN) ^ mask.pair(tag).1).to_be_bytes()
}

/// 收件人未知时使用的编号和加密方式。
pub(crate) const BLIND: (NodeId, Cipher) = (NodeId([0; 32]), Cipher::Aes);

/// 发往 id 的包所用的头部掩码。
pub(crate) fn mask_for(nok: &Key, id: &NodeId, cipher: Cipher) -> Mask {
    Mask::new(cipher, &crate::kdf(&nok.0, "hp", &[&id.0]))
}

/// 本机收包时，每把 NOK 需要的东西。
pub(crate) struct Nok {
    pub key: Key,
    pub prk: Prk,
    /// 只剩现存的会话还在用，见 [`super::Handshaker::keep_noks`]。
    pub old: bool,
    mask: Mask,
    blind: Mask,
}
impl Nok {
    pub fn new(key: &Key, id: &NodeId, cipher: Cipher) -> Nok {
        Nok { key: key.clone(), prk: Prk::new(&key.0), old: false, mask: mask_for(key, id, cipher), blind: mask_for(key, &BLIND.0, BLIND.1) }
    }
}

/// 依次用各把 NOK 试。绝大多数包第一把就对，只算一个分组。
#[inline]
pub(crate) fn parse(noks: &[Nok], blind: bool, datagram: &[u8], mut known: impl FnMut(&Header) -> bool) -> Option<Header> {
    let masked = u64::from_be_bytes(*datagram.first_chunk()?);
    let tag = datagram[HEAD..].last_chunk()?;
    for (i, nok) in noks.iter().enumerate() {
        let (own, relay) = nok.mask.pair(tag);
        let h = masked ^ own;
        let index = (h >> 41) as u32;
        if index != 0 {
            let x = Header::Session { index, class: (h >> 40 & 1) as u8, pn: h & PN };
            if known(&x) {
                return Some(x);
            }
        } else if let Some(x) = handshake(h, i, false) {
            return Some(x);
        }
        let h = masked ^ relay;
        let x = Header::Relay { circuit: (h >> 41) as u32, count: h & PN };
        if h >> 41 != 0 && h >> 40 & 1 == 0 && known(&x) {
            return Some(x);
        }
    }
    if blind {
        for (i, nok) in noks.iter().enumerate() {
            let h = masked ^ nok.blind.mask(tag);
            if let Some(x @ Header::Handshake { response: true, .. }) = handshake(h, i, true) {
                return Some(x);
            }
        }
    }
    None
}
fn handshake(h: u64, nok: usize, blind: bool) -> Option<Header> {
    let k = h as u8;
    (h >> 41 == 0 && (1..=K_MAX).contains(&k)).then_some(Header::Handshake {
        nok,
        blind,
        response: h >> 40 & 1 == 1,
        number: (h >> 16) as u32 & 0xff_ffff,
        symbol: (h >> 8) as u8,
        k,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wire(mask: &Mask, h: u64, len: usize) -> Vec<u8> {
        let mut d = vec![0; len];
        wwg_base::random(&mut d);
        let m = mask.mask(d.last_chunk().unwrap());
        d[..8].copy_from_slice(&(h ^ m).to_be_bytes());
        d
    }

    #[test]
    fn finds_the_right_key() {
        let me = NodeId([7; 32]);
        for cipher in [Cipher::Aes, Cipher::ChaCha] {
            let keys = [Key([1; 32]), Key([2; 32]), Key([3; 32])];
            let noks: Vec<Nok> = keys.iter().map(|k| Nok::new(k, &me, cipher)).collect();
            for (i, key) in keys.iter().enumerate() {
                let mask = mask_for(key, &me, cipher);
                let d = wire(&mask, head(INDEX_LIMIT - 1, 1, (1 << 40) - 5), 24);
                let want = Header::Session { index: INDEX_LIMIT - 1, class: 1, pn: (1 << 40) - 5 };
                let known = |h: &Header| matches!(h, Header::Session { index, .. } | Header::Relay { circuit: index, .. } if *index == INDEX_LIMIT - 1);
                assert_eq!(parse(&noks, false, &d, known), Some(want));
                assert_eq!(parse(&noks, true, &d, |_| false), None);

                // 同一个头换成另一个掩码，就只会认作中继头。
                let mut d = d;
                let (own, relay) = mask.pair(d.last_chunk().unwrap());
                let h = head(INDEX_LIMIT - 1, 0, 77);
                d[..8].copy_from_slice(&(h ^ relay).to_be_bytes());
                assert_eq!(parse(&noks, false, &d, known), Some(Header::Relay { circuit: INDEX_LIMIT - 1, count: 77 }));
                d[..8].copy_from_slice(&(h ^ own).to_be_bytes());
                assert_eq!(parse(&noks, false, &d, known), Some(Header::Session { index: INDEX_LIMIT - 1, class: 0, pn: 77 }));

                let d = wire(&mask, head(0, 1, 0xabcdef << 16 | 9 << 8 | 4), 45);
                let want = Header::Handshake { nok: i, blind: false, response: true, number: 0xabcdef, symbol: 9, k: 4 };
                assert_eq!(parse(&noks, false, &d, known), Some(want));

                // 收件人未知的只可能是应答，并且只在有握手进行时才试。
                let mask = mask_for(key, &BLIND.0, BLIND.1);
                let d = wire(&mask, head(0, 1, 5 << 16 | 1), 45);
                let want = Header::Handshake { nok: i, blind: true, response: true, number: 5, symbol: 0, k: 1 };
                assert_eq!(parse(&noks, true, &d, known), Some(want));
                assert_eq!(parse(&noks, false, &d, known), None);
                assert_eq!(parse(&noks, true, &wire(&mask, head(0, 0, 5 << 16 | 1), 45), known), None);
            }
        }
    }
    #[test]
    fn short_or_random() {
        let noks = [Nok::new(&Key([1; 32]), &NodeId([7; 32]), Cipher::Aes)];
        for len in 0..24 {
            assert_eq!(parse(&noks, true, &vec![0; len], |_| true), None);
        }
        let mut hits = 0;
        for _ in 0..100_000 {
            let mut d = [0; 60];
            wwg_base::random(&mut d);
            hits += parse(&noks, true, &d, |h| matches!(h, Header::Session { index, pn, .. } if *index < 1000 && *pn < 1 << 22)).is_some() as u32;
        }
        assert!(hits <= 1); // 期望值约 5×10⁻⁵
    }
}
