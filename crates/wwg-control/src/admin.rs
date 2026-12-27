//! 管理命令。命令和应答都能写成 JSON，由命令行经本地接口使用。
use crate::controller::{CODES, Code, Controller, GRANTS, Node, TAGS, USES, edge, ips, tidy_name};
use crate::join::domain;
use crate::map::private_pool;
use crate::msg::{Carrier, Offer, Reach, clip};
use crate::{Address, Member};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use wwg_base::Prefix;
use wwg_crypto::NodeId;

/// 网络设置。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub name: String,
    /// IPv4 地址池；为空则只用 IPv6。
    pub pool: Option<Prefix>,
    pub auto: Vec<Auto>,
    pub dns: Vec<IpAddr>,
    /// DNS 搜索域。
    pub search: Vec<String>,
    /// 是否允许 FEC。
    pub fec: bool,
    /// 允许使用的承载。
    pub carriers: Vec<Carrier>,
    /// 控制器的对外地址，写进加入码。
    pub addrs: Vec<Address>,
    /// 每隔多少天轮换一次 NOK，0 为不自动轮换。
    pub rotate_days: u32,
}
impl Default for Settings {
    fn default() -> Self {
        Settings {
            name: "wwg".into(),
            pool: Some(Prefix::new(Ipv4Addr::new(100, 64, 0, 0).into(), 10)),
            auto: vec![],
            dns: vec![],
            search: vec![],
            fec: true,
            carriers: vec![Carrier::Udp, Carrier::Tcp, Carrier::Tls, Carrier::Raw],
            addrs: vec![],
            rotate_days: 30,
        }
    }
}
impl Settings {
    pub(crate) fn check(&self) -> Result<(), String> {
        let error = if self.name.is_empty() || self.name.chars().count() > 64 || self.name.chars().any(char::is_control) {
            "网络名称应为 1 到 64 个字符"
        } else if self.pool.is_some_and(|p| !private_pool(&p)) {
            "地址池应为私有 IPv4 网段（10/8、172.16/12、192.168/16、100.64/10 之内），且不小于 /30"
        } else if self.auto.len() > 64 || self.auto.iter().any(|a| a.routes.len() > 64) {
            "自动批准规则太多"
        } else if self.dns.len() > 8 || self.search.len() > 16 || !self.search.iter().all(|s| domain(s)) {
            "DNS 服务器最多 8 个；搜索域最多 16 个，且应为合法的域名"
        } else if self.carriers.is_empty() || self.carriers.len() > 4 {
            "至少允许一种承载"
        } else if self.addrs.len() > 16 || self.addrs.iter().any(|a| a.carrier == Carrier::Raw) {
            "控制器地址最多 16 个，承载只能是 udp、tcp、tls"
        } else {
            return Ok(());
        };
        Err(error.into())
    }
}

/// 自动批准规则：成员新宣告的内容符合时直接批准。管理员撤销过的不再自动批准，只能由管理员重新批准。
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Auto {
    /// 只对带有此标签的成员有效；为空则对所有成员有效。
    pub tag: Option<String>,
    /// 批准这些网段及其中的子网。
    pub routes: Vec<Prefix>,
    pub exit: bool,
    pub relay: bool,
    /// 批准成员之间借用地址。
    pub ips: bool,
}

/// 批准某成员提供的内容。
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Grant {
    /// 其中的子网也一并批准。
    pub routes: Vec<Prefix>,
    pub exit: bool,
    pub relay: bool,
    /// 准许桥接：它登记的物理侧设备（IP 和 MAC）写进成员表，别的成员据此把二层的帧发给它。
    pub bridge: bool,
    /// 准许借出或借用这些地址。双方都要获准。
    pub ips: Vec<Prefix>,
}
impl fmt::Display for Grant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let flags = [(self.exit, "出口"), (self.relay, "中继"), (self.bridge, "桥接")];
        let flags = flags.into_iter().filter(|x| x.0).map(|x| x.1.to_string());
        let ips = self.ips.iter().map(|p| format!("地址 {p}"));
        f.write_str(&self.routes.iter().map(Prefix::to_string).chain(flags).chain(ips).collect::<Vec<_>>().join("、"))
    }
}
/// 加进一个网段，已经包含在内的不重复。
pub(crate) fn add(list: &mut Vec<Prefix>, p: Prefix) {
    if !list.iter().any(|x| x.covers(&p)) {
        list.retain(|x| !p.covers(x));
        list.push(p);
    }
}
/// 撤销一些网段；没有批准过，或者只是随更大的一起批准的，说明原因。
fn take(old: &[Prefix], gone: &[Prefix]) -> Result<(), String> {
    let Some(r) = gone.iter().find(|r| !old.iter().any(|x| r.covers(x))) else { return Ok(()) };
    Err(match old.iter().find(|x| x.covers(r)) {
        Some(x) => format!("{r} 是随 {x} 一起批准的，请撤销 {x}"),
        None => format!("没有批准过 {r}"),
    })
}

/// `node` 可以是名称、IP，或 NodeID 开头的至少 4 位。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Command {
    Members,
    /// 等待批准的设备，以及成员宣告了而没有批准的内容。
    Pending,
    Approve {
        node: String,
        /// 不用设备自报的名称。
        #[serde(default)]
        name: Option<String>,
    },
    Reject {
        node: String,
    },
    /// 一次移出多个成员时只需轮换一次 NOK。
    Kick {
        nodes: Vec<String>,
    },
    Rename {
        node: String,
        name: String,
    },
    /// 固定地址。地址平时也不会变，只在换地址池时重新分配。
    SetIp {
        node: String,
        ip4: Ipv4Addr,
    },
    SetTags {
        node: String,
        tags: Vec<String>,
    },
    /// 批准网段、出口、中继、桥接，以及借出或借用地址。什么都不写就批准该成员现在宣告的全部内容；桥接总要写明。
    Grant {
        node: String,
        #[serde(default)]
        grant: Grant,
    },
    /// 批准该成员现在宣告的全部网段，不含出口和中继。
    GrantRoutes {
        node: String,
    },
    /// 批准该成员现在想要借出、借用的全部地址。
    GrantIps {
        node: String,
    },
    /// 撤销批准。
    Revoke {
        node: String,
        grant: Grant,
    },
    NewCode {
        /// 有效的分钟数，0 为不限。
        #[serde(default)]
        minutes: u32,
        /// 只能用一次。
        #[serde(default)]
        once: bool,
        /// 最多用几次，0 为不限；不写就是 50 次。
        #[serde(default)]
        max: Option<u32>,
        /// 免批准。
        #[serde(default)]
        approve: bool,
        #[serde(default)]
        tags: Vec<String>,
        #[serde(default)]
        note: String,
    },
    Codes,
    /// 作废加入码；经它加入而尚未批准的设备一并拒绝。
    DropCode {
        id: u32,
    },
    /// 立即轮换 NOK。
    Rotate,
    Settings,
    /// 整体替换网络设置：先取出，改好再写回。
    Configure {
        settings: Settings,
    },
}
impl Command {
    /// 会不会改动状态；不会的只是查看。
    pub fn changes(&self) -> bool {
        !matches!(self, Command::Members | Command::Pending | Command::Codes | Command::Settings)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "reply", rename_all = "snake_case")]
pub enum Reply {
    Done { message: String },
    Error { message: String },
    Members { members: Vec<MemberInfo> },
    Pending { devices: Vec<PendingInfo>, offers: Vec<OfferInfo> },
    Code { code: CodeInfo },
    Codes { codes: Vec<CodeInfo> },
    Settings { settings: Settings },
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MemberInfo {
    pub member: Member,
    pub platform: String,
    /// 加入和最后在线的时刻，Unix 秒；从未在线为 0。
    pub joined: u64,
    pub seen: u64,
    /// 加入时所用加入码的编号；早期的记录里没有，为 0。
    #[serde(default)]
    pub code: u32,
    pub offer: Offer,
    pub grant: Grant,
    pub reach: Reach,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PendingInfo {
    pub id: NodeId,
    pub name: String,
    pub platform: String,
    pub since: u64,
    /// 所用加入码的编号。
    pub code: u32,
}
/// 某成员宣告了、还没有批准的内容。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OfferInfo {
    pub id: NodeId,
    pub name: String,
    pub offer: Offer,
    /// 登记了这么多个桥接的设备，而没有获准桥接。
    #[serde(default)]
    pub bridge: usize,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CodeInfo {
    pub id: u32,
    /// 完整的加入码，含有密钥。
    pub code: String,
    /// 有效期，Unix 秒；0 为不限。
    pub expires: u64,
    pub once: bool,
    /// 最多用几次，0 为不限。
    #[serde(default)]
    pub max: u32,
    pub approve: bool,
    pub tags: Vec<String>,
    pub note: String,
    pub uses: u32,
    /// 现在还能不能用来加入。
    pub usable: bool,
}

type Outcome = Result<Reply, String>;
fn done(message: impl Into<String>) -> Outcome {
    Ok(Reply::Done { message: message.into() })
}
fn tidy_tags(tags: Vec<String>) -> Result<Vec<String>, String> {
    let ok = |t: &String| (1..=32).contains(&t.len()) && t.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-');
    if tags.len() > TAGS || !tags.iter().all(ok) {
        return Err(format!("标签最多 {TAGS} 个，每个 1 到 32 个字符，只能用小写字母、数字和短横线"));
    }
    let mut seen = HashSet::new();
    Ok(tags.into_iter().filter(|t| seen.insert(t.clone())).collect())
}

impl Controller {
    /// 执行一条管理命令。只应来自本机的管理员。
    pub fn command(&mut self, now: u64, c: Command) -> Reply {
        let changes = c.changes();
        let r = self.run(now, c).unwrap_or_else(|message| Reply::Error { message });
        self.vital |= changes && self.save;
        r
    }
    fn run(&mut self, now: u64, c: Command) -> Outcome {
        match c {
            Command::Members => {
                let pairs = self.st.map.members().iter().zip(&self.st.nodes);
                let members = pairs.map(|(m, n)| MemberInfo {
                    member: m.clone(),
                    platform: n.platform.clone(),
                    joined: n.joined,
                    seen: if m.online { now } else { n.seen },
                    code: n.code,
                    offer: n.offer.clone(),
                    grant: n.grant.clone(),
                    reach: n.reach.clone(),
                });
                Ok(Reply::Members { members: members.collect() })
            }
            Command::Pending => {
                let devices =
                    self.st.pending.iter().map(|p| PendingInfo { id: p.id, name: p.name.clone(), platform: p.platform.clone(), since: p.since, code: p.code });
                let pairs = self.st.map.members().iter().zip(&self.st.nodes);
                let offers = pairs.map(|(m, n)| {
                    let routes = n.offer.routes.iter().filter(|r| !m.routes.contains(r)).copied().collect();
                    let exit = if m.exit == n.offer.exit { Default::default() } else { n.offer.exit };
                    let bridge = if n.grant.bridge { 0 } else { n.bridge.len() };
                    let granted = |p: &Prefix| n.grant.ips.iter().any(|g| g.covers(p));
                    let lend = n.offer.lend.iter().filter(|p| !granted(p)).copied().collect();
                    let borrow = n.offer.borrow.iter().filter(|l| !granted(&Prefix::host(l.ip))).copied().collect();
                    let offer = Offer { routes, exit, relay: n.offer.relay && !m.relay, lend, borrow };
                    OfferInfo { id: m.id, name: m.name.clone(), offer, bridge }
                });
                Ok(Reply::Pending { devices: devices.collect(), offers: offers.filter(|o| o.offer != Offer::default() || o.bridge != 0).collect() })
            }
            Command::Approve { node, name } => {
                let i = self.find_pending(&node)?;
                let mut p = self.st.pending[i].clone();
                if let Some(name) = name {
                    p.name = tidy_name(&name);
                }
                let id = p.id;
                self.admit(now, p)?;
                self.st.pending.retain(|p| p.id != id);
                self.approved(now, &id);
                let m = self.st.map.get(&id).expect("刚加进去");
                done(format!("已批准 {}，地址 {}", m.name, m.addrs().map(|a| a.to_string()).collect::<Vec<_>>().join("、")))
            }
            Command::Reject { node } => {
                let i = self.find_pending(&node)?;
                let p = self.st.pending.remove(i);
                self.save = true;
                self.deny(now, &p.id, "管理员拒绝了加入请求");
                done(format!("已拒绝 {}", p.name))
            }
            Command::Kick { nodes } => {
                let ids: Vec<NodeId> = nodes.iter().map(|n| self.find(n)).collect::<Result<_, _>>()?;
                if ids.contains(&self.me.id()) {
                    return Err("不能移出监听端自己。要解散网络，请在这台设备上运行 wwg leave".into());
                }
                self.kick(now, &ids);
                let mut message = format!("已移出 {} 个成员", ids.iter().collect::<HashSet<_>>().len());
                // 设备知道自己用过的加入码，换个身份又能自动进来
                let open = self.st.codes.iter().filter(|c| c.approve && !c.once && c.check(now).is_ok());
                let open: Vec<_> = open.map(|c| c.id.to_string()).collect();
                if !open.is_empty() {
                    message += &format!("。加入码 {} 仍可重复使用且免批准，若移出的设备不可信，请一并作废", open.join("、"));
                }
                done(message)
            }
            Command::Rename { node, name } => {
                let id = self.find(&node)?;
                if !name.bytes().any(|c| c.is_ascii_alphanumeric()) {
                    return Err("名称里至少要有一个字母或数字".into());
                }
                let name = tidy_name(&name);
                if self.st.map.members().iter().any(|m| m.name == name && m.id != id) {
                    return Err(format!("名称 {name} 已有成员使用"));
                }
                self.edit(now, &id, |m| m.name = name.clone());
                done(format!("已改名为 {name}"))
            }
            Command::SetIp { node, ip4 } => {
                let id = self.find(&node)?;
                let pool = self.st.settings.pool.ok_or("网络没有启用 IPv4")?;
                if !pool.contains(ip4.into()) || edge(&pool, ip4) {
                    return Err(format!("{ip4} 不是地址池 {pool} 里可用的地址"));
                }
                if let Some(m) = self.st.map.members().iter().find(|m| m.ip4 == Some(ip4) && m.id != id) {
                    return Err(format!("{ip4} 已分配给 {}", m.name));
                }
                self.edit(now, &id, |m| m.ip4 = Some(ip4));
                done(format!("地址已改为 {ip4}"))
            }
            Command::SetTags { node, tags } => {
                let (id, tags) = (self.find(&node)?, tidy_tags(tags)?);
                self.edit(now, &id, |m| m.tags = tags);
                done("标签已更新")
            }
            Command::GrantRoutes { node } => {
                let id = self.find(&node)?;
                let routes = self.st.nodes[self.at(&id).expect("刚找到")].offer.routes.clone();
                if routes.is_empty() {
                    return Err("该成员没有宣告任何网段".into());
                }
                self.run(now, Command::Grant { node: id.to_string(), grant: Grant { routes, ..Default::default() } })
            }
            Command::GrantIps { node } => {
                let id = self.find(&node)?;
                let ips: Vec<Prefix> = ips(&self.st.nodes[self.at(&id).expect("刚找到")].offer).collect();
                if ips.is_empty() {
                    return Err("该成员没有要借出或借用地址".into());
                }
                self.run(now, Command::Grant { node: id.to_string(), grant: Grant { ips, ..Default::default() } })
            }
            Command::Grant { node, mut grant } => {
                let id = self.find(&node)?;
                let n = &self.st.nodes[self.at(&id).expect("刚找到")];
                if grant == Grant::default() {
                    grant =
                        Grant { routes: n.offer.routes.clone(), exit: n.offer.exit.any(), relay: n.offer.relay, bridge: false, ips: ips(&n.offer).collect() };
                }
                if grant == Grant::default() {
                    return Err("该成员没有宣告任何网段，也没有要求当出口或中继".into());
                }
                if let Some(r) = grant.routes.iter().chain(&grant.ips).find(|r| !self.routable(r)) {
                    return Err(format!("不能批准 {r}：与地址池重叠，或是默认路由、回环、组播等特殊网段"));
                }
                if grant.routes.len() + n.grant.routes.len() > GRANTS || grant.ips.len() + n.grant.ips.len() > GRANTS {
                    return Err("批准的网段太多".into());
                }
                self.regrant(now, &id, |n| {
                    grant.routes.iter().for_each(|r| add(&mut n.grant.routes, *r));
                    grant.ips.iter().for_each(|p| add(&mut n.grant.ips, *p));
                    n.grant.exit |= grant.exit;
                    n.grant.relay |= grant.relay;
                    n.grant.bridge |= grant.bridge;
                });
                done(format!("已批准 {grant}"))
            }
            Command::Revoke { node, grant } => {
                let id = self.find(&node)?;
                let old = &self.st.nodes[self.at(&id).expect("刚找到")].grant;
                take(&old.routes, &grant.routes)?;
                take(&old.ips, &grant.ips)?;
                self.regrant(now, &id, |n| {
                    n.grant.routes.retain(|x| !grant.routes.iter().any(|r| r.covers(x)));
                    n.grant.ips.retain(|x| !grant.ips.iter().any(|p| p.covers(x)));
                    n.grant.exit &= !grant.exit;
                    n.grant.relay &= !grant.relay;
                    n.grant.bridge &= !grant.bridge;
                    grant.routes.iter().for_each(|r| add(&mut n.denied.routes, *r));
                    grant.ips.iter().for_each(|p| add(&mut n.denied.ips, *p));
                    n.denied.exit |= grant.exit;
                    n.denied.relay |= grant.relay;
                });
                done(format!("已撤销 {grant}"))
            }
            Command::NewCode { minutes, once, max, approve, tags, note } => {
                if self.st.settings.addrs.is_empty() {
                    return Err("还没有设置控制器的对外地址，对方无从连接".into());
                }
                if self.st.codes.len() >= CODES {
                    return Err(format!("加入码已有 {CODES} 张，请先作废不用的"));
                }
                let expires = if minutes == 0 { 0 } else { (now / 60 + 1 + minutes as u64).min(u32::MAX as u64) as u32 };
                self.st.last_code += 1;
                self.st.codes.push(Code::new(self.st.last_code, expires, once, max.unwrap_or(USES), approve, tidy_tags(tags)?, clip(&note)));
                (self.save, self.doors) = (true, true);
                Ok(Reply::Code { code: self.code_info(now, self.st.codes.last().expect("刚加进去")) })
            }
            Command::Codes => Ok(Reply::Codes { codes: self.st.codes.iter().map(|c| self.code_info(now, c)).collect() }),
            Command::DropCode { id } => {
                let i = self.st.codes.iter().position(|c| c.id == id).ok_or_else(|| format!("没有编号为 {id} 的加入码"))?;
                self.st.codes.remove(i);
                (self.save, self.doors) = (true, true);
                // 等待批准的设备可能已换用别的加入码重连，因此逐台答复
                for p in self.st.pending.extract_if(.., |p| p.code == id).collect::<Vec<_>>() {
                    self.deny(now, &p.id, "加入码已作废");
                }
                self.drop_guests(now, id);
                done("已作废")
            }
            Command::Rotate => {
                self.rotate(now);
                done("新的 NOK 已下发，旧的再用 24 小时")
            }
            Command::Settings => Ok(Reply::Settings { settings: self.st.settings.clone() }),
            Command::Configure { mut settings } => {
                settings.check()?;
                settings.carriers.sort();
                settings.carriers.dedup();
                let old = std::mem::replace(&mut self.st.settings, settings);
                if let Err(e) = self.renumber(now) {
                    self.st.settings = old;
                    return Err(e);
                }
                self.save = true;
                self.net_changed(now);
                done("网络设置已更新")
            }
        }
    }

    fn regrant(&mut self, now: u64, id: &NodeId, f: impl FnOnce(&mut Node)) {
        let i = self.at(id).expect("调用者刚找到");
        f(&mut self.st.nodes[i]);
        self.save = true;
        self.edit(now, id, |_| {});
    }
    fn code_info(&self, now: u64, c: &Code) -> CodeInfo {
        CodeInfo {
            id: c.id,
            code: self.join_code(c).to_string(),
            expires: c.expires as u64 * 60,
            once: c.once,
            max: c.most(),
            approve: c.approve,
            tags: c.tags.clone(),
            note: c.note.clone(),
            uses: c.uses,
            usable: c.check(now).is_ok(),
        }
    }
    fn find(&self, s: &str) -> Result<NodeId, String> {
        let ip = s.parse::<IpAddr>().ok();
        let named = |m: &Member| m.name.eq_ignore_ascii_case(s) || ip.is_some_and(|ip| m.addrs().any(|a| a == ip));
        only(self.st.map.members().iter().map(|m| (m.id, named(m))), s)
    }
    fn find_pending(&self, s: &str) -> Result<usize, String> {
        let all = &self.st.pending;
        let id = only(all.iter().map(|p| (p.id, p.name.eq_ignore_ascii_case(s))), s)?;
        Ok(all.iter().position(|p| p.id == id).expect("刚找到"))
    }
}
/// 按名称（第二项为真）或编号的开头找，结果必须唯一。两者一起看：名称是设备自己取的，
/// 可以故意与别人编号的开头相同，不能让管理员的命令落到它头上。
fn only(all: impl Iterator<Item = (NodeId, bool)>, s: &str) -> Result<NodeId, String> {
    let head = s.to_ascii_lowercase();
    let hit = |(id, named): &(NodeId, bool)| *named || head.len() >= 4 && id.to_string().starts_with(&head);
    match all.filter(hit).take(2).map(|x| x.0).collect::<Vec<_>>()[..] {
        [id] => Ok(id),
        [] => Err(format!("没有找到 {s}")),
        _ => Err(format!("与 {s} 相符的不止一个，请改用 IP，或把编号多写几位")),
    }
}
