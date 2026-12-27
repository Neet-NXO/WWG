//! 前向纠错：滑动窗口随机线性码（GF(2⁸)）。算法与参数见《WWG FEC 设计与实现指南》。
//! 不含套接字、定时器和加密；源包以“2 字节长度 + 内容”的源符号形式出入。
mod control;
mod decode;
mod encode;
mod gaps;
mod gf;

pub use control::{Control, Input, SPAN};
pub use decode::{Added, Decoder, Store};
pub use encode::{Plan, encode, mix};
pub use gaps::Gaps;
pub use gf::{Gf, Isa, gf};
