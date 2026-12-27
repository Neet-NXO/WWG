//! 流承载的开头（盐、填充长度、填充）和加密的长度字段。
//! 目的只是让字节流看起来完全随机，并认出持有网络密钥的一方；内容的保密由内层数据报自己负责。
use crate::fifo::Fifo;
use aes::Aes256Enc;
use aes::cipher::{BlockCipherEncrypt, KeyInit};
use wwg_crypto::{Aead, Cipher, kdf_into};

/// 盐 32 B，加密的填充长度 2 + 16 B。
pub const HEAD: usize = 50;
const PAD: usize = 900;
/// 每把 k0 只用一次。
const NONCE: [u8; 12] = [0; 12];

/// 长度字段的密钥流：AES-256(kl, 块号)，每块供 8 个长度使用。
pub struct Lens {
    aes: Aes256Enc,
    n: u128,
    block: [u8; 16],
    at: usize,
}
impl Lens {
    pub fn next(&mut self) -> u16 {
        if self.at == 16 {
            let mut b = self.n.to_be_bytes().into();
            self.aes.encrypt_block(&mut b);
            (self.block, self.at) = (b.into(), 0);
            self.n += 1;
        }
        self.at += 2;
        u16::from_be_bytes([self.block[self.at - 2], self.block[self.at - 1]])
    }
}

/// 由流密钥、盐和方向（0 发起方发出，1 接受方发出）得到 k0 与 kl。
fn derive(key: &[u8; 32], salt: &[u8], dir: u8) -> (Aead, Lens) {
    let mut k = [[0; 32]; 2];
    kdf_into(key, "stream", &[salt, &[dir]], k.as_flattened_mut());
    (Aead::new(Cipher::Aes, &k[0]), Lens { aes: Aes256Enc::new(&k[1].into()), n: 0, block: [0; 16], at: 16 })
}

/// 把流的开头写进 out。
pub fn open(key: &[u8; 32], dir: u8, out: &mut Fifo) -> Lens {
    let pad = wwg_base::random_below(PAD as u64 + 1) as usize;
    let b = &mut out.tail(HEAD + pad)[..HEAD + pad];
    wwg_base::random(b);
    let (k0, lens) = derive(key, &b[..32], dir);
    k0.seal(&NONCE, &[], &(pad as u16).to_be_bytes(), &mut b[32..HEAD]);
    out.add(HEAD + pad);
    lens
}

/// 核对对方的开头，返回填充长度。
pub fn check(key: &[u8; 32], dir: u8, head: &[u8; HEAD]) -> Option<(usize, Lens)> {
    let (k0, lens) = derive(key, &head[..32], dir);
    let mut b = *head;
    k0.open(&NONCE, &[], &mut b[32..])?;
    let pad = u16::from_be_bytes([b[32], b[33]]) as usize;
    (pad <= PAD).then_some((pad, lens))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 期望值由 Python（hashlib、cryptography）和 openssl 独立算出：密钥 00..1f，盐全 09，填充长 5。
    #[test]
    fn vectors() {
        let key = std::array::from_fn(|i| i as u8);
        let sealed: [[u8; 18]; 2] = [
            [0x20, 0x81, 0x63, 0x83, 0xd1, 0x70, 0x4c, 0x7c, 0x9e, 0x42, 0x5e, 0x65, 0xb9, 0x5f, 0x9f, 0x2f, 0x5d, 0x14],
            [0xbc, 0x84, 0x8f, 0xc0, 0x86, 0xe5, 0x07, 0x92, 0x41, 0x64, 0x66, 0xe6, 0x4a, 0xe4, 0x67, 0xbe, 0x2b, 0x94],
        ];
        // 每个方向的第 1、2、8、9 个长度掩码。
        let masks = [[0x700c, 0xfd45, 0x367e, 0x0c0d], [0xaed8, 0x1d22, 0x5ee4, 0x60ec]];
        for dir in 0..2 {
            let head: [u8; HEAD] = [&[9; 32][..], &sealed[dir]].concat().try_into().unwrap();
            let (pad, mut lens) = check(&key, dir as u8, &head).unwrap();
            let x: Vec<u16> = (0..9).map(|_| lens.next()).collect();
            assert_eq!((pad, [x[0], x[1], x[7], x[8]]), (5, masks[dir]));
        }
    }
    #[test]
    fn head_and_lengths() {
        let key = [7; 32];
        for dir in [0, 1] {
            let mut f = Fifo::default();
            let mut a = open(&key, dir, &mut f);
            let head: [u8; HEAD] = f.data()[..HEAD].try_into().unwrap();
            let (pad, mut b) = check(&key, dir, &head).unwrap();
            assert_eq!(f.len(), HEAD + pad);
            assert!((0..100).all(|_| a.next() == b.next()));
            assert!(check(&key, 1 - dir, &head).is_none(), "方向不同");
            assert!(check(&[8; 32], dir, &head).is_none(), "密钥不同");
            for i in 0..HEAD {
                let mut h = head;
                h[i] ^= 1;
                assert!(check(&key, dir, &h).is_none(), "第 {i} 字节改动后仍然通过");
            }
        }
    }
}
