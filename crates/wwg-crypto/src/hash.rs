//! SHA3-256 与 HKDF-SHA3-256。
use aws_lc_rs::digest::{Context, SHA3_256};
use std::fmt;
use zeroize::{Zeroize, Zeroizing};

/// 32 字节的密钥。丢弃时清零，Debug 不显示内容。
#[derive(Clone, PartialEq, Eq)]
pub struct Key(pub [u8; 32]);
impl Key {
    pub fn random() -> Key {
        let mut k = Key([0; 32]);
        wwg_base::random(&mut k.0);
        k
    }
}
impl Drop for Key {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}
impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Key(..)")
    }
}

fn finish(c: Context) -> [u8; 32] {
    c.finish().as_ref().try_into().expect("SHA3-256 的输出是 32 字节")
}
/// 每一部分前加 8 字节大端长度，拼接方式因此没有歧义。
fn update(c: &mut Context, parts: &[&[u8]]) {
    for p in parts {
        c.update(&(p.len() as u64).to_be_bytes());
        c.update(p);
    }
}

/// SHA3-256，每一部分前加 8 字节大端长度。
pub fn hash(parts: &[&[u8]]) -> [u8; 32] {
    let mut c = Context::new(&SHA3_256);
    update(&mut c, parts);
    finish(c)
}

/// HMAC-SHA3-256（aws-lc-rs 的 hmac 没有 SHA3）。这里的密钥都不超过一个分组。
fn hmac(key: &[u8], feed: impl FnOnce(&mut Context)) -> [u8; 32] {
    let mut pad = Zeroizing::new([0x36u8; 136]);
    assert!(key.len() <= pad.len());
    for (p, k) in pad.iter_mut().zip(key) {
        *p ^= k;
    }
    let mut inner = Context::new(&SHA3_256);
    inner.update(&pad[..]);
    feed(&mut inner);
    for p in pad.iter_mut() {
        *p ^= 0x36 ^ 0x5c;
    }
    let mut outer = Context::new(&SHA3_256);
    outer.update(&pad[..]);
    outer.update(&finish(inner));
    finish(outer)
}

/// HKDF 提取后的密钥。同一把密钥要展开很多次时留着它，省一半运算。
pub(crate) struct Prk(Key);
impl Prk {
    pub fn new(key: &[u8]) -> Prk {
        Prk(Key(hmac(b"WWG/1", |c| c.update(key))))
    }
    pub fn expand(&self, label: &str, ctx: &[&[u8]], out: &mut [u8]) {
        assert!(out.len() <= 255 * 32);
        let mut t = Key([0; 32]);
        for (i, chunk) in out.chunks_mut(32).enumerate() {
            t = Key(hmac(&self.0.0, |c| {
                if i > 0 {
                    c.update(&t.0);
                }
                c.update(label.as_bytes());
                c.update(&[0]);
                update(c, ctx);
                c.update(&[i as u8 + 1]);
            }));
            chunk.copy_from_slice(&t.0[..chunk.len()]);
        }
    }
}

pub fn kdf(key: &[u8], label: &str, ctx: &[&[u8]]) -> [u8; 32] {
    let mut out = [0; 32];
    kdf_into(key, label, ctx, &mut out);
    out
}
/// HKDF-SHA3-256：PRK = HMAC("WWG/1", key)，info = label ‖ 0x00 ‖ 各 ctx（每个前加 8 字节长度）。
pub fn kdf_into(key: &[u8], label: &str, ctx: &[&[u8]], out: &mut [u8]) {
    Prk::new(key).expand(label, ctx, out);
}

#[cfg(test)]
pub(crate) fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}
#[cfg(test)]
mod tests {
    use super::*;
    /// 期望值由 Python 的 hashlib、hmac 独立算出。
    #[test]
    fn vectors() {
        let key: Vec<u8> = (0..32).collect();
        // NIST 的 HMAC-SHA3-256 示例 1。
        let mac = hmac(&key, |c| c.update(b"Sample message for keylen<blocklen"));
        assert_eq!(mac[..], unhex("4fe8e202c4f058e8dddc23d8c34e467343e23555e24fc2f025d598f558f67205"));
        assert_eq!(hash(&[])[..], unhex("a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"));
        assert_eq!(hash(&[b"abc", b""])[..], unhex("d48dd1dd235c5674d489728d0555bed527766e779662423c3ec842380ea5a5eb"));
        let mut out = [0; 80];
        kdf_into(&key, "data", &[b"abc", &[1], &[]], &mut out);
        assert_eq!(
            out[..],
            unhex(
                "d7a591e7919158757951df69564036dbc53ab858e6733639ccbb536e5bde1c711b85291deaddddd1d9282b78d289ef0995591c4e337cdc0655c355e5d408579c2cd6e843ad03e739676250c0140b712c"
            )
        );
        assert_eq!(kdf(&key, "data", &[b"abc", &[1], &[]]), out[..32]);
    }
    #[test]
    fn parts_are_unambiguous() {
        assert_ne!(hash(&[b"ab", b"c"]), hash(&[b"a", b"bc"]));
        assert_ne!(kdf(b"k", "a", &[b"b"]), kdf(b"k", "ab", &[]));
        assert_eq!(format!("{:?}", Key([7; 32])), "Key(..)");
    }
}
