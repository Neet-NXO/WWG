//! 对称加密与头部掩码。两者都由接收方的硬件决定用哪一种算法。
use crate::Key;
use aes::Aes256Enc;
use aes::cipher::{BlockCipherEncrypt, KeyInit};
use aws_lc_rs::aead::{AES_256_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use std::fmt;

/// 标签长度。
pub const TAG: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize), serde(rename_all = "lowercase"))]
pub enum Cipher {
    Aes,
    ChaCha,
}
impl Cipher {
    /// 有 AES 指令选 AES-256-GCM，否则选 ChaCha20-Poly1305。
    pub fn best() -> Cipher {
        if aes::hardware_accelerated() { Cipher::Aes } else { Cipher::ChaCha }
    }
}

pub struct Aead(LessSafeKey);
impl Aead {
    pub fn new(cipher: Cipher, key: &[u8; 32]) -> Aead {
        let alg = match cipher {
            Cipher::Aes => &AES_256_GCM,
            Cipher::ChaCha => &CHACHA20_POLY1305,
        };
        Aead(LessSafeKey::new(UnboundKey::new(alg, key).expect("密钥长度正确")))
    }
    /// out 写入密文和标签，长度必须正好是 text 加 16。
    #[inline]
    pub fn seal(&self, nonce: &[u8; 12], aad: &[u8], text: &[u8], out: &mut [u8]) {
        let (body, tag) = out.split_at_mut(text.len());
        let nonce = Nonce::assume_unique_for_key(*nonce);
        self.0.seal_out_of_place_scatter(nonce, Aad::from(aad), text, body, &[], tag).expect("输出长度应为明文加 16");
    }
    /// 就地解密，返回明文长度。失败时 data 的内容不定。
    #[inline]
    pub fn open(&self, nonce: &[u8; 12], aad: &[u8], data: &mut [u8]) -> Option<usize> {
        let nonce = Nonce::assume_unique_for_key(*nonce);
        self.0.open_in_place(nonce, Aad::from(aad), data).ok().map(|text| text.len())
    }
}
impl fmt::Debug for Aead {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Aead(..)")
    }
}

/// 头部掩码：由密文的标签算出 8 字节，与头明文异或。
pub struct Mask(Kind);
enum Kind {
    // 展开后的轮密钥在没有 AES 指令的机器上有 1 KB，放在堆上。
    Aes(Box<Aes256Enc>),
    ChaCha(Key),
}
impl Mask {
    pub fn new(cipher: Cipher, key: &[u8; 32]) -> Mask {
        Mask(match cipher {
            Cipher::Aes => Kind::Aes(Box::new(Aes256Enc::new(key.into()))),
            Cipher::ChaCha => Kind::ChaCha(Key(*key)),
        })
    }
    /// 数据报自己的头所用的掩码，按大端读作整数。
    #[inline]
    pub fn mask(&self, tag: &[u8; TAG]) -> u64 {
        self.pair(tag).0
    }
    /// 两个掩码：数据报自己的头用第一个，中继头用第二个。中继转发时，两个头相邻、标签相同、收件人也相同；
    /// 若用同一个掩码，把它们相异或就得到明文之差，路径上的人立即能认出中继流量。
    #[inline]
    pub fn pair(&self, tag: &[u8; TAG]) -> (u64, u64) {
        match &self.0 {
            Kind::Aes(aes) => {
                let mut block = (*tag).into();
                aes.encrypt_block(&mut block);
                let x = u128::from_be_bytes(block.into());
                ((x >> 64) as u64, x as u64)
            }
            Kind::ChaCha(key) => {
                let w = chacha_block(&key.0, tag).map(|w| w.swap_bytes() as u64);
                (w[0] << 32 | w[1], w[2] << 32 | w[3])
            }
        }
    }
}
impl fmt::Debug for Mask {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Mask(..)")
    }
}

/// RFC 8439 的 ChaCha20 单块；input 是 4 字节计数器和 12 字节 nonce。只为这一块引入整个库不值得。
fn chacha_block(key: &[u8; 32], input: &[u8; 16]) -> [u32; 16] {
    let word = |b: &[u8], i: usize| u32::from_le_bytes([b[4 * i], b[4 * i + 1], b[4 * i + 2], b[4 * i + 3]]);
    let mut s = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    for i in 0..8 {
        s[4 + i] = word(key, i);
    }
    for i in 0..4 {
        s[12 + i] = word(input, i);
    }
    let mut x = s;
    let mut quarter = |a: usize, b: usize, c: usize, d: usize| {
        for (l, r) in [(16, 12), (8, 7)] {
            x[a] = x[a].wrapping_add(x[b]);
            x[d] = (x[d] ^ x[a]).rotate_left(l);
            x[c] = x[c].wrapping_add(x[d]);
            x[b] = (x[b] ^ x[c]).rotate_left(r);
        }
    };
    for _ in 0..10 {
        for i in 0..4 {
            quarter(i, 4 + i, 8 + i, 12 + i);
        }
        for i in 0..4 {
            quarter(i, 4 + (i + 1) % 4, 8 + (i + 2) % 4, 12 + (i + 3) % 4);
        }
    }
    for (x, s) in x.iter_mut().zip(s) {
        *x = x.wrapping_add(s);
    }
    x
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::unhex;

    const BOTH: [Cipher; 2] = [Cipher::Aes, Cipher::ChaCha];

    #[test]
    fn mask_vectors() {
        let key: [u8; 32] = std::array::from_fn(|i| i as u8);
        // FIPS 197 附录 C.3。
        let tag = std::array::from_fn(|i| (i * 0x11) as u8);
        assert_eq!(Mask::new(Cipher::Aes, &key).mask(&tag), 0x8ea2_b7ca_5167_45bf);
        // RFC 8439 第 2.3.2 节：计数器 1，nonce 00:00:00:09:00:00:00:4a:00:00:00:00。
        let tag = [1, 0, 0, 0, 0, 0, 0, 9, 0, 0, 0, 0x4a, 0, 0, 0, 0];
        let block: Vec<u8> = chacha_block(&key, &tag).iter().flat_map(|w| w.to_le_bytes()).collect();
        assert_eq!(
            block,
            unhex(
                "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e\
                 d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e"
            )
        );
        assert_eq!(Mask::new(Cipher::ChaCha, &key).mask(&tag), 0x10f1_e7e4_d13b_5915);
    }
    #[test]
    fn aead_vectors() {
        // RFC 8439 第 2.8.2 节。
        let key: [u8; 32] = std::array::from_fn(|i| 0x80 + i as u8);
        let nonce = [7, 0, 0, 0, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47];
        let text = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let mut out = vec![0; text.len() + TAG];
        Aead::new(Cipher::ChaCha, &key).seal(&nonce, &unhex("50515253c0c1c2c3c4c5c6c7"), text, &mut out);
        assert_eq!(out[..8], unhex("d31a8d34648e60db"));
        assert_eq!(out[text.len()..], unhex("1ae10b594f09e26a7e902ecbd0600691"));
        // GCM 规范的示例 14：全零的密钥、nonce 和一个分组。
        let mut out = [0; 32];
        Aead::new(Cipher::Aes, &[0; 32]).seal(&[0; 12], &[], &[0; 16], &mut out);
        assert_eq!(out[..], unhex("cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919"));
    }
    #[test]
    fn open_rejects_any_change() {
        for cipher in BOTH {
            let aead = Aead::new(cipher, &[9; 32]);
            for len in [0, 1, 15, 16, 17, 1420] {
                let text = vec![0x5a; len];
                let mut out = vec![0; len + TAG];
                aead.seal(&[1; 12], b"head", &text, &mut out);
                let mut ok = out.clone();
                assert_eq!(aead.open(&[1; 12], b"head", &mut ok), Some(len));
                assert_eq!(ok[..len], text);
                assert_eq!(aead.open(&[1; 12], b"Head", &mut out.clone()), None);
                assert_eq!(aead.open(&[2; 12], b"head", &mut out.clone()), None);
                for i in [0, len / 2, len, len + 15] {
                    let mut bad = out.clone();
                    bad[i] ^= 1;
                    assert_eq!(aead.open(&[1; 12], b"head", &mut bad), None);
                }
            }
            for len in 0..TAG {
                assert_eq!(aead.open(&[1; 12], &[], &mut vec![0; len]), None);
            }
        }
    }
}
