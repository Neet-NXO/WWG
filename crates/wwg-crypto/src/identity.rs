//! 节点身份：两把私钥，以及由公钥得出的编号。
use crate::hash::{Key, Prk};
use crate::{hash, kdf, kem, sign};
use std::fmt;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use zeroize::Zeroizing;

/// 定长的编号，文本形式为十六进制。
macro_rules! hex_id {
    ($name:ident, $n:literal, $what:literal) => {
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
            }
        }
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{self}")
            }
        }
        impl FromStr for $name {
            type Err = String;
            fn from_str(s: &str) -> Result<Self, String> {
                let bad = || format!("不是合法的{}：{s}", $what);
                let digits: Vec<u8> = s.chars().map(|c| c.to_digit(16).map(|d| d as u8)).collect::<Option<_>>().ok_or_else(bad)?;
                if digits.len() != 2 * $n {
                    return Err(bad());
                }
                Ok($name(std::array::from_fn(|i| digits[2 * i] << 4 | digits[2 * i + 1])))
            }
        }
        #[cfg(feature = "serde")]
        impl serde::Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.collect_str(self)
            }
        }
        #[cfg(feature = "serde")]
        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let s = <std::borrow::Cow<'de, str>>::deserialize(d)?;
                s.parse().map_err(serde::de::Error::custom)
            }
        }
    };
}

/// 设备编号：两把公钥的散列，因此能自证。
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NodeId(pub [u8; 32]);
hex_id!(NodeId, 32, "节点编号");
impl NodeId {
    pub fn of(kem: &kem::Public, dsa: &[u8; sign::PUBLIC]) -> NodeId {
        NodeId(hash(&[kem, dsa]))
    }
}

/// 网络编号：控制器签名公钥的散列。
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NetworkId(pub [u8; 16]);
hex_id!(NetworkId, 16, "网络编号");
impl NetworkId {
    pub fn of(controller: &[u8; sign::PUBLIC]) -> NetworkId {
        NetworkId(*hash(&[controller]).first_chunk().expect("散列长 32 字节"))
    }
}

/// 本机的两把私钥。公钥在创建时推导，不存盘。
pub struct Identity {
    seed: Zeroizing<[u8; Identity::SEED]>,
    kem: kem::Secret,
    kem_public: Box<kem::Public>,
    signer: sign::Signer,
    id: NodeId,
    /// 混入各种随机数的本机长期秘密。
    secret: Key,
}
impl Identity {
    /// 存盘长度：KEM 种子 64 字节，DSA 种子 32 字节。
    pub const SEED: usize = kem::SEED + sign::SEED;

    pub fn generate() -> Identity {
        let mut seed = Zeroizing::new([0; Identity::SEED]);
        wwg_base::random(&mut seed[..]);
        Identity::from_seed(&seed)
    }
    pub fn from_seed(seed: &[u8; Identity::SEED]) -> Identity {
        let (kem, kem_public) = kem::Secret::from_seed(seed.first_chunk().expect("种子长度固定"));
        let signer = sign::Signer::from_seed(seed.last_chunk().expect("种子长度固定"));
        Identity { id: NodeId::of(&kem_public, signer.public()), secret: Key(kdf(seed, "secret", &[])), seed: Zeroizing::new(*seed), kem, kem_public, signer }
    }
    /// 存盘内容，只能写进权限为 0600 的文件。
    pub fn seed(&self) -> &[u8; Identity::SEED] {
        &self.seed
    }
    pub fn id(&self) -> NodeId {
        self.id
    }
    pub fn kem_public(&self) -> &kem::Public {
        &self.kem_public
    }
    pub fn dsa_public(&self) -> &[u8; sign::PUBLIC] {
        self.signer.public()
    }
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.signer.sign(msg)
    }
    pub fn decap(&self, ct: &kem::Ciphertext) -> Key {
        self.kem.decap(ct)
    }
    /// 封装。随机数里混入本机长期秘密、时刻和计数：系统随机数失效，或者虚拟机从快照恢复、两份得到相同的随机数时，
    /// 仍不可预测、不会重复。公钥不合法时为 None。
    pub fn encap(&self, public: &kem::Public) -> Option<(kem::Ciphertext, Key)> {
        let mut random = Key([0; 32]);
        self.mixed("encap", &mut random.0);
        kem::encap(public, &random.0)
    }
    /// 一次性的 KEM 密钥对。
    pub(crate) fn ephemeral(&self) -> (kem::Secret, Box<kem::Public>) {
        let mut seed = Zeroizing::new([0; kem::SEED]);
        self.mixed("ephemeral", &mut seed[..]);
        kem::Secret::from_seed(&seed)
    }
    fn mixed(&self, label: &str, out: &mut [u8]) {
        static COUNT: AtomicU64 = AtomicU64::new(0);
        let n = COUNT.fetch_add(1, Relaxed);
        let t = (std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos()) as u64, wwg_base::now().to_bits());
        Prk::new(&Key::random().0).expand(label, &[&self.secret.0, &t.0.to_be_bytes(), &t.1.to_be_bytes(), &n.to_be_bytes()], out);
    }
}
impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Identity({})", self.id)
    }
}

#[cfg(test)]
impl Identity {
    /// 冒充别人：私钥仍是自己的。
    pub(crate) fn pretend(mut self, id: NodeId) -> Identity {
        self.id = id;
        self
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn seed_round_trip() {
        let a = Identity::generate();
        let b = Identity::from_seed(a.seed());
        assert!(a.id() == b.id() && a.kem_public() == b.kem_public() && a.dsa_public() == b.dsa_public());
        assert_eq!(a.id().0, hash(&[a.kem_public(), a.dsa_public()]));
        assert!(sign::verify(b.dsa_public(), b"x", &a.sign(b"x")));
        let (c1, s1) = b.encap(a.kem_public()).unwrap();
        let (c2, s2) = b.encap(a.kem_public()).unwrap();
        assert!(c1 != c2 && s1 != s2 && a.decap(&c1) == s1);
        assert!(!format!("{a:?}").contains(&format!("{:02x}{:02x}{:02x}", a.seed()[0], a.seed()[1], a.seed()[2])));
    }
    #[test]
    fn text_form() {
        let id = NodeId(std::array::from_fn(|i| i as u8 * 7));
        assert_eq!(id.to_string().len(), 64);
        assert_eq!(id.to_string().parse::<NodeId>().unwrap(), id);
        assert_eq!(id.to_string().to_uppercase().parse::<NodeId>().unwrap(), id);
        for bad in ["", "00", &"0".repeat(63), &"0".repeat(65), &"g".repeat(64), &"é".repeat(32), &"+1".repeat(32)] {
            assert!(bad.parse::<NodeId>().is_err(), "{bad}");
        }
        assert!("0".repeat(32).parse::<NetworkId>().is_ok());
    }
}
