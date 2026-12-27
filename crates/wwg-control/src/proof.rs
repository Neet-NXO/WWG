//! 出示证书：合规检查要求来源设备持有某个 CA 签发的证书时，设备用证书的私钥签名，证明私钥在自己手里。
//!
//! 签的是控制台给的随机数和设备自己的编号。随机数每半天换一次，所以旧的签名、别的设备的签名都不能拿来用。
use crate::codec::b64;
use serde::{Deserialize, Serialize};
use wwg_crypto::NodeId;

/// 一次最多出示这么多张，合计这么多字节，编码后不超过 [`crate::MAX_REQUEST`]。
pub const PROOFS: usize = 8;
pub const ROOM: usize = 40 << 10;

/// 控制台的要求，写在 [`crate::View`] 里。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Prove {
    #[serde(with = "b64")]
    pub nonce: [u8; 32],
    /// 认可的 CA，PEM 格式，每项可以有几张。
    pub cas: Vec<String>,
}
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Der(#[serde(with = "b64")] pub Vec<u8>);

/// 一张证书，以及用它的私钥对 [`statement`] 的签名。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Proof {
    /// 从设备的证书起，到根证书之前。
    pub chain: Vec<Der>,
    /// TLS 1.3 的签名算法编号。
    pub scheme: u16,
    pub sig: Der,
}
/// 设备出示的全部证书；没有合适的时为空。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Proofs {
    /// 用的是哪个随机数。
    #[serde(with = "b64")]
    pub nonce: [u8; 32],
    pub all: Vec<Proof>,
}
/// 要签名的内容。开头的文字使它不会与证书的其他用途相混。
pub fn statement(id: &NodeId, nonce: &[u8; 32]) -> Vec<u8> {
    [b"WWG certificate proof v1\0", &id.0[..], nonce].concat()
}
