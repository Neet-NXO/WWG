//! 与控制器之间的接口。两边都在同一个进程里，但各在各的线程。

use crate::model::Info;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use wwg_control::bundle::Collect;
use wwg_control::flow::Flow;
use wwg_control::proof::Proofs;
use wwg_control::{Command, Reply};
use wwg_crypto::NodeId;

/// 由控制器实现。方法可以短暂阻塞，只会在管理接口自己的线程里调用。
pub trait Backend: Send + Sync + 'static {
    fn command(&self, c: Command) -> Reply;
    /// 策略变了，而且已经写盘：请对每台设备重新取一次视图（[`crate::Api::view`]），把变化发下去。
    fn refresh(&self);
    /// 请这些设备在接下来的 `secs` 秒里每秒报一次指标，到期自动停止。有人在看时会不断续期。
    fn watch(&self, nodes: &[NodeId], secs: u32);
    fn test_start(&self, t: &TestRequest) -> Result<(), String>;
    fn test_stop(&self, id: &str);
    /// 请一台设备收集诊断资料，结果见 [`Event::Piece`]、[`Event::Packed`]。开始了就一定会有结果。
    fn collect(&self, id: &NodeId, c: &Collect) -> Result<(), String>;
}

/// 控制器告诉管理接口的事。放进队列就返回。
#[derive(Clone, Debug, PartialEq)]
pub enum Event {
    /// 已经成为成员。`code` 是所用加入码的编号，不是用加入码来的为 0。
    Joined {
        id: NodeId,
        code: u32,
    },
    /// 提出加入，正在等批准，还不是成员。
    Waiting {
        id: NodeId,
        name: String,
    },
    /// 不再是成员：被移出，或自己离开。
    Left {
        id: NodeId,
    },
    Online {
        id: NodeId,
        from: Option<IpAddr>,
    },
    Offline {
        id: NodeId,
    },
    /// 设备报告的资料，有变化时才发。
    Info {
        id: NodeId,
        info: Info,
    },
    /// 设备上报的流量记录，和太多而没有记下的条数。
    Flows {
        id: NodeId,
        flows: Vec<Flow>,
        lost: u64,
    },
    /// 设备出示的证书。
    Proofs {
        id: NodeId,
        proofs: Proofs,
    },
    /// 诊断资料的一段，`job` 是 [`Collect::id`]。
    Piece {
        job: String,
        at: u64,
        data: Vec<u8>,
    },
    /// 交完了，或者没有交成的原因。
    Packed {
        job: String,
        result: Result<(), String>,
    },
    /// 设置改了，请事件线程重算到期的事。管理接口自己用。
    Tick,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Both,
    Up,
    Down,
}
#[derive(Clone, Debug, PartialEq)]
pub struct TestRequest {
    pub id: String,
    pub from: NodeId,
    pub to: NodeId,
    pub direction: Direction,
    pub seconds: u32,
}

/// 一台设备到一个成员的统计。计数都是自连上以来的累计值，百分比和速率由管理接口按两次之差来算。
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct LinkStats {
    /// 内层字节。
    pub inner_tx: u64,
    pub inner_rx: u64,
    /// 线上字节，含包头、修复包和重传。
    pub wire_tx: u64,
    /// 发出的源包、修复包、重传包。
    pub source: u64,
    pub repair: u64,
    pub rtx: u64,
    /// 收的方向：应收、线上丢、纠错补回、重传补回、最终没到。
    pub expected: u64,
    pub missed: u64,
    pub fixed: u64,
    pub refetched: u64,
    pub gone: u64,
    pub up: bool,
    pub fec: bool,
    pub srtt_ms: f64,
    pub min_ms: f64,
    /// 估计的可用速率。
    pub mbps: f64,
    pub mtu: u32,
    /// 正在使用的承载条数。
    pub count: u32,
    pub cipher: String,
    /// 流量多的在前，最多 8 条。
    pub paths: Vec<PathStats>,
}
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PathStats {
    /// `udp`、`tcp`、`tls`、`raw`。
    pub kind: String,
    /// 经过的中继；直连为空。
    pub relay: Option<String>,
    pub mtu: u32,
    pub active: bool,
    pub dead: bool,
    pub rtt_ms: f64,
    pub min_ms: f64,
    pub mbps: f64,
}

/// 延迟，毫秒。
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Delay {
    pub min: f64,
    pub mean: f64,
    pub p99: f64,
    pub jitter: f64,
}
/// 一个方向的测速结果：`rate` 是 Mbps，`delay` 是满载时的延迟，其余是百分比。
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Way {
    pub rate: f64,
    pub loss: f64,
    pub after_fec: f64,
    pub residual: f64,
    pub repair: f64,
    pub rtx: f64,
    pub dropped: f64,
    pub delay: Option<Delay>,
}
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct TestResult {
    pub kind: Option<String>,
    pub carriers: Option<u32>,
    pub relayed: Option<bool>,
    pub idle: Option<Delay>,
    pub up: Option<Way>,
    pub down: Option<Way>,
}
/// 测速过程里每 250 毫秒一个。
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct TestSample {
    /// `idle`、`up`、`down`。
    pub phase: String,
    /// 从这一阶段开始算起的毫秒数。
    pub t: u32,
    pub mbps: Option<f64>,
    pub rtt_ms: Option<f64>,
    pub loss: Option<f64>,
    pub residual: Option<f64>,
}
