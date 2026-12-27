//! 二进制与文本互转。Base32 与 Base64 只差每个字符的位数和字母表。
use serde::{Deserialize, Deserializer, Serializer, de::Error};
use std::borrow::Cow;
use std::fmt::Display;
use std::str::FromStr;
use wwg_crypto::Key;

pub struct Base {
    bits: u32,
    abc: &'static [u8],
    rev: [u8; 256],
}
impl Base {
    const fn new(abc: &'static [u8]) -> Base {
        let (mut rev, mut i) = ([255; 256], 0);
        while i < abc.len() {
            rev[abc[i] as usize] = i as u8;
            i += 1;
        }
        Base { bits: abc.len().trailing_zeros(), abc, rev }
    }
    pub fn has(&self, c: char) -> bool {
        c.is_ascii() && self.rev[c as usize] != 255
    }
    /// 不加填充字符。
    pub fn encode(&self, data: &[u8]) -> String {
        let mut out = String::with_capacity((data.len() * 8).div_ceil(self.bits as usize));
        let (mut acc, mut n) = (0u32, 0);
        for b in data {
            (acc, n) = (acc << 8 | *b as u32, n + 8);
            while n >= self.bits {
                n -= self.bits;
                out.push(self.abc[(acc >> n) as usize % self.abc.len()] as char);
            }
        }
        if n > 0 {
            out.push(self.abc[(acc << (self.bits - n)) as usize % self.abc.len()] as char);
        }
        out
    }
    /// 一段内容只有一种写法：多余的字符和不为零的零头都不接受。
    pub fn decode(&self, s: &str) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(s.len() * self.bits as usize / 8);
        let (mut acc, mut n) = (0u32, 0);
        for c in s.bytes() {
            let v = self.rev[c as usize];
            if v == 255 {
                return None;
            }
            (acc, n) = (acc << self.bits | v as u32, n + self.bits);
            if n >= 8 {
                n -= 8;
                out.push((acc >> n) as u8);
            }
        }
        (n < self.bits && acc & ((1 << n) - 1) == 0).then_some(out)
    }
}
pub const B32: Base = Base::new(b"abcdefghijklmnopqrstuvwxyz234567");
pub const B64: Base = Base::new(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/");

/// 字节串在 JSON 里写成 Base64，用法为 `#[serde(with = "b64")]`。
pub mod b64 {
    use super::*;
    pub fn serialize<S: Serializer>(v: impl AsRef<[u8]>, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&B64.encode(v.as_ref()))
    }
    pub fn deserialize<'de, T: TryFrom<Vec<u8>>, D: Deserializer<'de>>(d: D) -> Result<T, D::Error> {
        let raw = B64.decode(&Cow::<str>::deserialize(d)?);
        raw.and_then(|v| v.try_into().ok()).ok_or_else(|| D::Error::custom("Base64 内容不对"))
    }
}
/// 同上，用于密钥。
pub mod key {
    use super::*;
    pub fn serialize<S: Serializer>(v: &Key, s: S) -> Result<S::Ok, S::Error> {
        b64::serialize(v.0, s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Key, D::Error> {
        b64::deserialize(d).map(Key)
    }
}
/// 列表里认不出的项直接略过：新版本可能增加承载种类，旧版本应当照常使用其余的。
pub mod known {
    use super::*;
    pub fn serialize<T: Display, S: Serializer>(v: &[T], s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(v.iter().map(T::to_string))
    }
    pub fn deserialize<'de, T: FromStr, D: Deserializer<'de>>(d: D) -> Result<Vec<T>, D::Error> {
        Ok(Vec::<Cow<str>>::deserialize(d)?.iter().filter_map(|s| s.parse().ok()).collect())
    }
}
/// 本库的类型用 Display 和 FromStr 的写法进出 JSON。
macro_rules! serde_text {
    ($($t:ty),*) => { $(
        impl serde::Serialize for $t {
            fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.collect_str(self)
            }
        }
        impl<'de> serde::Deserialize<'de> for $t {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                <std::borrow::Cow<str> as serde::Deserialize>::deserialize(d)?.parse().map_err(serde::de::Error::custom)
            }
        }
    )* };
}
pub(crate) use serde_text;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn known_values() {
        // RFC 4648 第 10 节的例子，去掉填充
        for (raw, b32, b64) in [("", "", ""), ("f", "my", "Zg"), ("fo", "mzxq", "Zm8"), ("foobar", "mzxw6ytboi", "Zm9vYmFy")] {
            assert_eq!((B32.encode(raw.as_bytes()), B64.encode(raw.as_bytes())), (b32.into(), b64.into()));
        }
        for bad in ["a", "mZ", "é!", "m1"] {
            assert_eq!(B32.decode(bad), None);
        }
        // 多一个字符、零头不为零
        assert_eq!((B32.decode("mya"), B32.decode("mz")), (None, None));
        assert_eq!((B64.decode("Zh"), B64.decode("Z")), (None, None));
    }
    #[test]
    fn round_trip() {
        let mut rng = wwg_base::Rng(1);
        for n in 0..200 {
            let data: Vec<u8> = (0..n).map(|_| rng.next() as u8).collect();
            for b in [&B32, &B64] {
                assert_eq!(b.decode(&b.encode(&data)).as_ref(), Some(&data));
            }
        }
    }
}
