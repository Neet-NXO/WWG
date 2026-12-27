//! 密码与握手：对称加密、头部掩码、KDF、ML-KEM-768、ML-DSA-65、节点身份，
//! 以及仅用后量子算法的握手状态机、会话密钥和重放窗口。不做 I/O，不读时钟。
mod cipher;
mod fragment;
mod handshake;
mod hash;
mod header;
mod identity;
pub mod kem;
mod keys;
pub mod sign;

pub use cipher::{Aead, Cipher, Mask, TAG};
pub use fragment::Piece;
pub use handshake::{Directory, Established, Event, Handshaker, LinkState, Out, Peer, Source, Target, To, UNCONFIRMED_LIFE};
pub use hash::{Key, hash, kdf, kdf_into};
pub use header::{HEAD, Header, head, relay_head};
pub use identity::{Identity, NetworkId, NodeId};
pub use keys::{PN_LIMIT, Replay, Session};
