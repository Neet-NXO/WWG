//! 诊断资料：控制台请一台设备收集，设备打成一个 zip，分段交来。
//!
//! 控制器要一段（[`Notice::Collect`]、[`Notice::More`]），设备才发一段（[`crate::Request::Piece`]），
//! 所以不会挤占别的消息，也随时可以停下。设备默认不允许（[`crate::Info::jobs`]），不允许的设备收到了也不理会。
use crate::codec::b64;
use crate::msg::{Notice, clean};
use serde::{Deserialize, Serialize};
use wwg_crypto::NodeId;

/// 一段最多这么多字节，编码后不超过 [`crate::MAX_REQUEST`]。
pub const PIECE: usize = 32 << 10;
/// 整份最多这么多字节。
pub const MAX_BUNDLE: usize = 8 << 20;
/// 收集之前最多先记录这么多分钟。
pub const MINUTES: u32 = 5;
/// 收集和打包、交来每一段，各最多等这么多秒。
const WAIT: u64 = 90;

/// 打包之前，在设备上就换掉哪些内容。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Hide {
    #[default]
    Nothing,
    /// 公网地址，和不属于这个网络的域名。
    Public,
    /// 连同内网地址、网卡地址和设备的名称。
    All,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Collect {
    pub id: String,
    /// 先这么多分钟记录详细的过程，再收集；0 为立即收集。
    #[serde(default)]
    pub minutes: u32,
    /// 最近多少行日志。
    #[serde(default)]
    pub lines: u32,
    #[serde(default)]
    pub hide: Hide,
}
/// 其中的一段，或者办不到的原因。
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Piece {
    pub id: String,
    pub at: u64,
    #[serde(with = "b64", skip_serializing_if = "Vec::is_empty")]
    pub data: Vec<u8>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub last: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// 控制器记着请谁收集、收到了哪里。
#[derive(Default)]
pub(crate) struct Jobs(Vec<Job>);
struct Job {
    from: NodeId,
    id: String,
    got: u64,
    until: u64,
}
/// 收下一段以后。
pub(crate) enum Next {
    /// 接着要。
    More(Notice),
    Done,
    Failed(String),
}
impl Jobs {
    pub fn busy(&self, from: &NodeId) -> bool {
        self.0.iter().any(|j| j.from == *from)
    }
    pub fn start(&mut self, now: u64, from: NodeId, c: &Collect) {
        self.0.push(Job { from, id: c.id.clone(), got: 0, until: now + 60 * c.minutes as u64 + WAIT });
    }
    /// 是不是正等着的那一段。
    pub fn wants(&self, from: &NodeId, p: &Piece) -> bool {
        self.0.iter().any(|j| j.from == *from && j.id == p.id && j.got == p.at)
    }
    /// 收下 [`Self::wants`] 的一段。
    pub fn take(&mut self, now: u64, p: &Piece) -> Next {
        let Some(i) = self.0.iter().position(|j| j.id == p.id) else { return Next::Failed(String::new()) };
        let j = &mut self.0[i];
        j.got += p.data.len() as u64;
        let bad = match &p.error {
            Some(e) => Some(clean(e, 200)),
            None if j.got > MAX_BUNDLE as u64 => Some("诊断资料太大".into()),
            None if p.data.is_empty() => Some("设备交来的资料不完整".into()),
            None => None,
        };
        if bad.is_none() && !p.last {
            j.until = now + WAIT;
            return Next::More(Notice::More { id: p.id.clone(), at: j.got });
        }
        self.0.swap_remove(i);
        bad.map_or(Next::Done, Next::Failed)
    }
    /// 设备断开了：返回它没有交完的。
    pub fn left(&mut self, id: &NodeId) -> Option<String> {
        self.0.extract_if(.., |j| j.from == *id).map(|j| j.id).next()
    }
    /// 取出等得太久的，返回下一个到期的时刻。
    pub fn tidy(&mut self, now: u64) -> (Vec<(NodeId, String)>, Option<u64>) {
        let late = self.0.extract_if(.., |j| j.until <= now).map(|j| (j.from, j.id)).collect();
        (late, self.0.iter().map(|j| j.until).min())
    }
}
