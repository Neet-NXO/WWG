//! 协议里不做 I/O、不读时钟的部件：控制帧编解码、IP 与二层语义、可靠控制流、路径 MTU 探测、打洞策略。
//! 时间由调用者传入，单位秒。来自网络的字节，任何内容、任何长度都不会引发 panic。
pub mod ip;
pub mod l2;
pub mod nat;
pub mod pmtu;
pub mod stream;
pub mod wire;
