//! 每台设备的“视图”：它能看到谁、谁能连它、能走哪些网段和出口、怎样解析域名。
//! 由控制平面按策略算出，经控制器下发，设备执行。没有控制平面时用 [`View::open`]。
//!
//! `T` 是对成员的称呼：平时是编号；下发时是它在收件人那张成员表里的次序，短得多。

use crate::proof::Prove;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use wwg_base::Prefix;
use wwg_crypto::NodeId;

/// 一些成员。默认策略是全通，成员很多时不能逐个列出，所以有“除了……以外的全部”。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Who<T = NodeId> {
    Only(Vec<T>),
    AllBut(Vec<T>),
}
impl<T: PartialEq> Who<T> {
    pub fn has(&self, id: &T) -> bool {
        match self {
            Who::Only(v) => v.contains(id),
            Who::AllBut(v) => !v.contains(id),
        }
    }
    pub fn none(&self) -> bool {
        matches!(self, Who::Only(v) if v.is_empty())
    }
}
impl<T> Who<T> {
    fn rename<U>(&self, f: &mut impl FnMut(&T) -> Option<U>) -> Who<U> {
        match self {
            Who::Only(v) => Who::Only(v.iter().filter_map(f).collect()),
            Who::AllBut(v) => Who::AllBut(v.iter().filter_map(f).collect()),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Proto {
    All,
    Tcp,
    Udp,
    Icmp,
}
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Target {
    /// 设备自己。
    Me,
    Net(Prefix),
    /// 域名，`*.` 开头的包括全部下级。
    Domains(Vec<String>),
    /// 公网：经本机出去的全部流量。
    Internet,
}
/// 谁可以向哪里发起。拒绝的先于允许的，都不符合就丢弃；已放行的连接，回程的包不再核对。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule<T = NodeId> {
    pub from: Who<T>,
    pub to: Target,
    pub proto: Proto,
    /// 首尾都含；空为不限。
    pub ports: Vec<(u16, u16)>,
    pub deny: bool,
}
/// 经别的成员可以到达的地方。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reach<T = NodeId> {
    pub id: String,
    pub name: String,
    pub to: Target,
    /// 由谁转发，优先级小的先用；相同时由设备挑近的。
    pub via: Vec<(T, u32)>,
    /// 域名解析的结果变了以后，旧地址仍然保留路由。
    pub keep: bool,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Exit<T = NodeId> {
    pub id: String,
    pub name: String,
    pub via: Vec<(T, u32)>,
    /// 可以选作全局出口。为假时只供路由表使用。
    pub global: bool,
    /// 自动选作全局出口。
    pub auto: bool,
}
/// 本机要替别人转发的。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Forward {
    pub to: Target,
    pub masquerade: bool,
}
/// 出口路由表的一项。`via` 为空是直连。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Table {
    pub nets: Vec<Prefix>,
    pub via: Option<String>,
}
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Dns {
    /// 为假时不碰设备的 DNS 设置。
    pub managed: bool,
    /// 设备域名的后缀：成员 `nas` 的域名是 `nas.<后缀>`。
    pub domain: String,
    pub servers: Vec<Servers>,
    pub zones: Vec<Zone>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Servers {
    pub at: Vec<(IpAddr, u16)>,
    /// 空为默认服务器，负责全部域名。
    pub domains: Vec<String>,
    pub search: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum RecordType {
    A,
    Aaaa,
    Cname,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Zone {
    pub domain: String,
    pub search: bool,
    /// 完整的域名（开头可以是 `*.`）、类型、内容、TTL。
    pub records: Vec<(String, RecordType, String, u32)>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct View<T = NodeId> {
    pub peers: Who<T>,
    pub rules: Vec<Rule<T>>,
    pub reach: Vec<Reach<T>>,
    pub forward: Vec<Forward>,
    pub exits: Vec<Exit<T>>,
    pub table: Vec<Table>,
    pub dns: Dns,
    pub ipv6: bool,
    /// 允许控制台让本机与别的成员测速。设备自己也可以关掉。
    pub remote_test: bool,
    /// 管理员要求记录流量，见 [`crate::flow`]。没有打开时不写出来。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log: Option<Log>,
    /// 附加的域名标签，各由哪些成员共用。
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub labels: Vec<(String, Vec<T>)>,
    /// 合规检查要看这些程序是不是正在运行：可执行文件的完整路径，最多 [`LOOK`] 个。
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub look: Vec<String>,
    /// 合规检查要求出示证书。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prove: Option<Prove>,
}
/// 路径各不超过 [`PATH`] 字节，全部在运行时一条消息也放得下。
pub const LOOK: usize = 100;
pub const PATH: usize = 250;
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Log {
    /// 也统计包数和字节数。
    pub sizes: bool,
}
/// 缺的项都按最严的算。
impl<T> Default for View<T> {
    fn default() -> Self {
        View::closed()
    }
}
impl<T> View<T> {
    /// 还没有启用控制台时：成员之间全通。
    pub fn open() -> Self {
        let all = || Who::AllBut(vec![]);
        let rule = Rule { from: all(), to: Target::Me, proto: Proto::All, ports: vec![], deny: false };
        View { peers: all(), rules: vec![rule], ipv6: true, remote_test: true, ..View::closed() }
    }
    /// 等待批准、登录过期、所有者被停用：谁也看不到。
    pub fn closed() -> Self {
        View {
            peers: Who::Only(vec![]),
            rules: vec![],
            reach: vec![],
            forward: vec![],
            exits: vec![],
            table: vec![],
            dns: Dns::default(),
            ipv6: false,
            remote_test: false,
            log: None,
            labels: vec![],
            look: vec![],
            prove: None,
        }
    }
    /// 换一种称呼。f 给不出的成员就此略去。
    pub fn rename<U>(&self, mut f: impl FnMut(&T) -> Option<U>) -> View<U> {
        let f = &mut f;
        let mut via = |v: &[(T, u32)]| v.iter().filter_map(|(x, n)| Some((f(x)?, *n))).collect();
        let reach = self.reach.iter().map(|r| Reach { id: r.id.clone(), name: r.name.clone(), to: r.to.clone(), via: via(&r.via), keep: r.keep }).collect();
        let exits = self.exits.iter().map(|e| Exit { id: e.id.clone(), name: e.name.clone(), via: via(&e.via), global: e.global, auto: e.auto }).collect();
        let labels = self.labels.iter().map(|(l, v)| (l.clone(), v.iter().filter_map(&mut *f).collect::<Vec<_>>())).filter(|l| !l.1.is_empty()).collect();
        let rule = |r: &Rule<T>| Rule { from: r.from.rename(f), to: r.to.clone(), proto: r.proto, ports: r.ports.clone(), deny: r.deny };
        View {
            labels,
            look: self.look.clone(),
            prove: self.prove.clone(),
            rules: self.rules.iter().map(rule).collect(),
            peers: self.peers.rename(f),
            reach,
            exits,
            forward: self.forward.clone(),
            table: self.table.clone(),
            dns: self.dns.clone(),
            ipv6: self.ipv6,
            remote_test: self.remote_test,
            log: self.log,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_fields_are_closed() {
        assert_eq!(serde_json::from_str::<View>("{}").unwrap(), View::closed());
        let v = View::open();
        assert_eq!(serde_json::from_str::<View>(&serde_json::to_string(&v).unwrap()).unwrap(), v);
        assert!(v.peers.has(&NodeId([1; 32])) && !View::closed().peers.has(&NodeId([1; 32])));
    }
}
