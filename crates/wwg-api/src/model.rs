//! 存盘的内容。能与 NetBird 的应答字段一致的，就直接用同一个结构读写。

use crate::util::Time;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use wwg_base::Prefix;
use wwg_control::view::RecordType;
use wwg_crypto::NodeId;

/// 内建的用户组，成员总是全部设备，不能改也不能删。
pub const ALL: &str = "All";
pub const DOMAIN: &str = "wwg.internal";

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct State {
    pub id: String,
    pub created_at: Time,
    pub created_by: String,
    #[serde(default)]
    pub settings: Settings,
    pub users: BTreeMap<String, User>,
    #[serde(default)]
    pub idps: BTreeMap<String, Idp>,
    #[serde(default)]
    pub invites: BTreeMap<String, Invite>,
    #[serde(default)]
    pub tokens: BTreeMap<String, Token>,
    /// 键是会话令牌的散列。
    #[serde(default)]
    pub sessions: BTreeMap<String, Session>,
    /// 网络里的全部成员，不含等待批准的。
    #[serde(default)]
    pub peers: BTreeMap<NodeId, Peer>,
    #[serde(default)]
    pub setup_keys: BTreeMap<String, SetupKey>,
    pub groups: BTreeMap<String, Group>,
    #[serde(default)]
    pub policies: BTreeMap<String, Policy>,
    #[serde(default)]
    pub posture_checks: BTreeMap<String, PostureCheck>,
    #[serde(default)]
    pub routes: BTreeMap<String, Route>,
    #[serde(default)]
    pub networks: BTreeMap<String, Network>,
    #[serde(default)]
    pub exit_nodes: BTreeMap<String, ExitNode>,
    #[serde(default)]
    pub exit_routes: BTreeMap<String, ExitRoute>,
    #[serde(default)]
    pub nameservers: BTreeMap<String, NameserverGroup>,
    #[serde(default)]
    pub zones: BTreeMap<String, Zone>,
    #[serde(default)]
    pub dns: DnsSettings,
    #[serde(default)]
    pub last_rotated: Time,
    #[serde(default)]
    pub mail: Mail,
    /// 通知发到哪里。
    #[serde(default)]
    pub channels: BTreeMap<String, Channel>,
    /// 操作记录和流量记录持续发到哪里。
    #[serde(default)]
    pub streams: BTreeMap<u64, Stream>,
    #[serde(default)]
    pub last_stream: u64,
}
/// 发信服务器。`host` 为空就不发邮件。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Mail {
    pub host: String,
    pub port: u16,
    pub security: Security,
    pub username: String,
    pub password: String,
    pub from: String,
}
impl Default for Mail {
    fn default() -> Self {
        let e = String::new;
        Mail { host: e(), port: 465, security: Security::Tls, username: e(), password: e(), from: e() }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Security {
    Tls,
    Starttls,
    None,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Channel {
    #[serde(rename = "type")]
    pub kind: ChannelKind,
    #[serde(default)]
    pub target: Goal,
    pub event_types: Vec<String>,
    pub enabled: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelKind {
    Email,
    Webhook,
}
/// 邮件只用 `emails`，网址只用另外两个。
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Goal {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub emails: Vec<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub url: String,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Stream {
    pub platform: Platform,
    pub config: BTreeMap<String, String>,
    pub enabled: bool,
    #[serde(default)]
    pub created_at: Time,
    #[serde(default)]
    pub updated_at: Time,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Platform {
    GenericHttp,
}
impl State {
    /// 要不要记录这台设备的流量。
    pub fn logs(&self, id: &NodeId) -> bool {
        let x = &self.settings.extra;
        let groups = &x.network_traffic_logs_groups;
        x.network_traffic_logs_enabled
            && (groups.is_empty() || groups.iter().any(|g| self.groups.get(g).is_some_and(|g| g.name == ALL || g.peers.contains(id))))
    }
    /// 某台设备所在的组，含 All。
    pub fn groups_of(&self, id: &NodeId) -> impl Iterator<Item = (&String, &Group)> {
        self.groups.iter().filter(move |g| g.1.name == ALL || g.1.peers.contains(id))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Owner,
    Admin,
    NetworkAdmin,
    BillingAdmin,
    Auditor,
    User,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Read,
    Create,
    Update,
    Delete,
}
/// 权限按这些模块划分；后两个是 WWG 自己的。网页照它决定显示什么。
pub const MODULES: [&str; 21] = [
    "accounts",
    "settings",
    "peers",
    "setup_keys",
    "groups",
    "policies",
    "posture_checks",
    "networks",
    "routes",
    "exit_nodes",
    "dns",
    "nameservers",
    "users",
    "pats",
    "events",
    "identity_providers",
    "remote_jobs",
    "notifications",
    "event_streaming",
    "exit_routes",
    "speedtests",
];
impl Role {
    pub fn may(self, module: &str, op: Op) -> bool {
        match self {
            Role::Owner => true,
            Role::Admin => module != "accounts" || op != Op::Delete,
            Role::Auditor => op == Op::Read,
            Role::NetworkAdmin => match module {
                "groups" | "policies" | "posture_checks" | "networks" | "routes" | "exit_nodes" | "exit_routes" | "dns" | "nameservers" | "speedtests" => true,
                "pats" => true,
                "accounts" | "settings" | "peers" | "setup_keys" | "users" | "events" => op == Op::Read,
                _ => false,
            },
            Role::BillingAdmin | Role::User => false,
        }
    }
    /// 只能看自己的设备。
    pub fn restricted(self) -> bool {
        matches!(self, Role::User | Role::BillingAdmin)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct User {
    pub email: String,
    pub name: String,
    pub role: Role,
    /// 散列后的密码；服务账号没有。
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub totp: Option<Totp>,
    pub auto_groups: Vec<String>,
    #[serde(default)]
    pub service: bool,
    #[serde(default)]
    pub blocked: bool,
    /// 用外部身份服务登录的：哪个身份服务，那边的用户编号。
    #[serde(default)]
    pub idp: Option<(String, String)>,
    /// 等管理员批准，这期间 `blocked` 也为真。
    #[serde(default)]
    pub pending: bool,
    /// `auto_groups` 里从身份服务同步来的。
    #[serde(default)]
    pub synced: Vec<String>,
    #[serde(default)]
    pub last_login: Time,
    pub created_at: Time,
}
impl User {
    pub fn new(email: String, name: String, role: Role) -> User {
        User {
            email,
            name,
            role,
            password: None,
            totp: None,
            auto_groups: vec![],
            service: false,
            blocked: false,
            idp: None,
            pending: false,
            synced: vec![],
            last_login: Time::NEVER,
            created_at: Time::now(),
        }
    }
    /// 在这里用邮箱和密码登录的。
    pub fn local(&self) -> bool {
        !self.service && self.idp.is_none()
    }
}
/// 外部身份服务。种类只影响网页上怎样显示，做法都是标准的 OpenID Connect。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IdpKind {
    Oidc,
    Zitadel,
    Pocketid,
    Adfs,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Idp {
    #[serde(rename = "type")]
    pub kind: IdpKind,
    pub name: String,
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Totp {
    /// 十六进制。
    pub secret: String,
    /// 还没有用验证码确认过的不生效。
    pub on: bool,
    /// 恢复码的散列，用掉一个删一个。
    pub recovery: Vec<String>,
    /// 用过的最后一个时间片，同一个验证码不能用两次。
    pub last: u64,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Session {
    pub user: String,
    pub created_at: Time,
    pub expires: Time,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Token {
    pub user: String,
    pub hash: String,
    pub name: String,
    pub expiration_date: Time,
    pub created_by: String,
    pub created_at: Time,
    #[serde(default)]
    pub last_used: Time,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Invite {
    pub hash: String,
    pub email: String,
    pub name: String,
    pub role: Role,
    pub auto_groups: Vec<String>,
    pub created_at: Time,
    pub created_by: String,
    pub expires_at: Time,
}

/// 控制器不管、只有管理接口要用的设备资料。名称、地址、在线状态以控制器为准。
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Peer {
    /// 管理员起的名称，可以是中文；空就用成员名。
    pub title: String,
    /// 由谁加入；用安装密钥加入的为空。
    pub user: String,
    pub setup_key: String,
    pub created_at: Time,
    pub last_login: Time,
    pub login_expiration: bool,
    pub inactivity_expiration: bool,
    /// 管理员收回了批准：留在列表里，但不能与任何设备通信。
    pub held: bool,
    /// 登录过期，重新登录之前不能通信。
    pub expired: bool,
    /// 离线 10 分钟后自动删除。
    pub ephemeral: bool,
    /// 可以附加域名标签：加入时用的安装密钥准许。
    pub labels: bool,
    /// 最近一次从哪里连来，以及那是什么地方。经别的中继来的不知道。
    pub from: Option<IpAddr>,
    pub place: Region,
    pub info: Info,
    /// 证明过自己持有哪些 CA 签发的证书，各到什么时候为止。CA 的称呼见 [`crate::certs::name`]。
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub certs: BTreeMap<String, Time>,
}
/// 国家是两个大写字母的代码，城市是英文名。不知道的为空。
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Region {
    pub country: String,
    pub city: String,
    /// GeoNames 里的编号，有的数据库没有。
    pub geoname: u32,
}
impl Peer {
    /// 生效的域名标签。
    pub fn labels(&self) -> &[String] {
        if self.labels { &self.info.labels } else { &[] }
    }
}
/// 设备自己报告的资料。
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Info {
    pub hostname: String,
    pub os: String,
    pub kernel: String,
    pub version: String,
    pub serial: String,
    /// 网卡的地址（带前缀长度）和 MAC。
    pub nics: Vec<(String, String)>,
    /// 设备想附加的域名标签。
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub labels: Vec<String>,
    /// 允许远程任务。
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub jobs: bool,
    /// 合规检查要看的程序里，正在运行的。
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub running: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SetupKey {
    /// 控制器里加入码的编号。
    pub code: u32,
    /// 加入码的前几位，供辨认。
    pub mask: String,
    pub name: String,
    pub reusable: bool,
    pub expires: Time,
    pub revoked: bool,
    pub used: u32,
    pub last_used: Time,
    pub auto_groups: Vec<String>,
    pub created_at: Time,
    pub updated_at: Time,
    pub usage_limit: u32,
    pub ephemeral: bool,
    /// 用它加入的设备可以附加域名标签。
    #[serde(default)]
    pub labels: bool,
    /// 用它加入的设备归这个用户所有；空为不归任何人。
    #[serde(default)]
    pub user: String,
    /// 加入时免批准。
    pub approve: bool,
    /// 控制器里还有这张加入码。它能放的数目有限，用完和过期的要拿掉。
    pub live: bool,
}
impl SetupKey {
    pub fn state(&self, now: Time) -> &'static str {
        if self.revoked {
            "revoked"
        } else if !self.expires.is_never() && now >= self.expires {
            "expired"
        } else if self.usage_limit != 0 && self.used >= self.usage_limit {
            "overused"
        } else {
            "valid"
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Host,
    Subnet,
    Domain,
    Peer,
    ExitNode,
}
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Resource {
    pub id: String,
    #[serde(rename = "type")]
    pub kind: Kind,
}
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Group {
    pub name: String,
    #[serde(default)]
    pub peers: BTreeSet<NodeId>,
    #[serde(default)]
    pub resources: BTreeSet<Resource>,
    /// 同步身份服务的用户组时建立的。
    #[serde(default)]
    pub jwt: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Accept,
    Drop,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    All,
    Tcp,
    Udp,
    Icmp,
    #[serde(rename = "netbird-ssh")]
    Ssh,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ports {
    pub start: u16,
    pub end: u16,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Policy {
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub enabled: bool,
    #[serde(default)]
    pub source_posture_checks: Vec<String>,
    pub rules: Vec<Rule>,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Rule {
    #[serde(default)]
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub enabled: bool,
    pub action: Action,
    #[serde(default)]
    pub bidirectional: bool,
    pub protocol: Protocol,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub port_ranges: Vec<Ports>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<String>,
    #[serde(default, rename = "sourceResource", skip_serializing_if = "Option::is_none")]
    pub source: Option<Resource>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub destinations: Vec<String>,
    #[serde(default, rename = "destinationResource", skip_serializing_if = "Option::is_none")]
    pub destination: Option<Resource>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PostureCheck {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub checks: Checks,
}
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Checks {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nb_version_check: Option<MinVersion>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_version_check: Option<OsVersions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_network_range_check: Option<Ranges>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geo_location_check: Option<Spots>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_check: Option<Programs>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_check: Option<Authorities>,
    /// 还不支持的检查。只用来在建立时拒绝，存下的总是空的。
    #[serde(flatten)]
    pub other: BTreeMap<String, serde_json::Value>,
}
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct MinVersion {
    pub min_version: String,
}
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct MinKernel {
    pub min_kernel_version: String,
}
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct OsVersions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub android: Option<MinVersion>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub darwin: Option<MinVersion>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ios: Option<MinVersion>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linux: Option<MinKernel>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub windows: Option<MinKernel>,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Ranges {
    pub ranges: Vec<Prefix>,
    pub action: Allow,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Spots {
    pub locations: Vec<Spot>,
    pub action: Allow,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Spot {
    pub country_code: String,
    /// 空表示整个国家。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub city_name: String,
}
/// 列出的都要在运行。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Programs {
    pub processes: Vec<Program>,
}
/// 要持有其中一个 CA 签发的证书。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Authorities {
    /// PEM 格式，每项可以有几张。
    pub ca_certificates: Vec<String>,
}
/// 可执行文件在各个系统里的位置。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Program {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub linux_path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mac_path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub windows_path: String,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Allow {
    Allow,
    Deny,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Route {
    #[serde(default)]
    pub description: String,
    pub network_id: String,
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer: Option<NodeId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_groups: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<Prefix>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domains: Option<Vec<String>>,
    pub metric: u32,
    #[serde(default)]
    pub masquerade: bool,
    pub groups: Vec<String>,
    #[serde(default)]
    pub keep_route: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_control_groups: Option<Vec<String>>,
    #[serde(default)]
    pub skip_auto_apply: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Network {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub resources: BTreeMap<String, NetResource>,
    #[serde(default)]
    pub routers: BTreeMap<String, Router>,
}
/// 属于哪些组记在 [`Group::resources`] 里。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NetResource {
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub address: String,
    pub enabled: bool,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Router {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer: Option<NodeId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_groups: Option<Vec<String>>,
    pub metric: u32,
    #[serde(default)]
    pub masquerade: bool,
    pub enabled: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ExitNode {
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub enabled: bool,
    #[serde(default = "yes")]
    pub auto_apply: bool,
    pub peers: Vec<ExitPeer>,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ExitPeer {
    pub peer_id: NodeId,
    pub metric: u32,
    pub enabled: bool,
}
fn yes() -> bool {
    true
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ExitRoute {
    pub name: String,
    pub enabled: bool,
    pub networks: Vec<Prefix>,
    /// 出口编号，或 `direct`。
    pub via: String,
    pub groups: Vec<String>,
}
pub const DIRECT: &str = "direct";

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Nameserver {
    pub ip: std::net::IpAddr,
    #[serde(default = "udp")]
    pub ns_type: String,
    pub port: u16,
}
fn udp() -> String {
    "udp".into()
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NameserverGroup {
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub nameservers: Vec<Nameserver>,
    pub enabled: bool,
    pub groups: Vec<String>,
    #[serde(default)]
    pub primary: bool,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub search_domains_enabled: bool,
}
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsSettings {
    pub disabled_management_groups: Vec<String>,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Zone {
    pub name: String,
    pub domain: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default)]
    pub enable_search_domain: bool,
    pub distribution_groups: Vec<String>,
    #[serde(default)]
    pub records: BTreeMap<String, Record>,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Record {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: RecordType,
    pub content: String,
    pub ttl: u32,
}

/// 账号设置。标着“只保存”的在 WWG 里还没有对应的功能，存下来只为让现成的脚本能用。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub peer_login_expiration_enabled: bool,
    pub peer_login_expiration: u32,
    pub peer_inactivity_expiration_enabled: bool,
    pub peer_inactivity_expiration: u32,
    pub regular_users_view_blocked: bool,
    pub groups_propagation_enabled: bool,
    pub routing_peer_dns_resolution_enabled: bool,
    pub dns_domain: String,
    pub extra: Extra,
    pub local_mfa_enabled: bool,
    /// 哪些组的设备使用 IPv6；空为都不用。
    pub ipv6_enabled_groups: Vec<String>,
    pub peer_hostname_collision_rejected: bool,
    /// 从身份服务给出的这项声明里取用户组；空为 `groups`。
    pub jwt_groups_enabled: bool,
    pub jwt_groups_claim_name: String,
    /// 只许这些组的人登录，写的是组名；空为不限。
    pub jwt_allow_groups: Vec<String>,
    /// 用身份服务登录时先让人挑选账号。
    pub peer_login_select_account_enabled: bool,
    // 以下只保存。
    pub peer_expose_enabled: bool,
    pub peer_expose_groups: Vec<String>,
    pub lazy_connection_enabled: bool,
    pub auto_update_version: String,
    pub auto_update_always: bool,
    pub metrics_push_enabled: bool,
}
impl Default for Settings {
    fn default() -> Self {
        Settings {
            peer_login_expiration_enabled: true,
            peer_login_expiration: 86400,
            peer_inactivity_expiration_enabled: false,
            peer_inactivity_expiration: 600,
            regular_users_view_blocked: true,
            groups_propagation_enabled: true,
            routing_peer_dns_resolution_enabled: true,
            dns_domain: DOMAIN.into(),
            extra: Extra::default(),
            local_mfa_enabled: false,
            ipv6_enabled_groups: vec![],
            peer_hostname_collision_rejected: false,
            jwt_groups_enabled: false,
            jwt_groups_claim_name: String::new(),
            jwt_allow_groups: vec![],
            peer_expose_enabled: false,
            peer_expose_groups: vec![],
            lazy_connection_enabled: false,
            auto_update_version: "disabled".into(),
            auto_update_always: false,
            metrics_push_enabled: false,
            peer_login_select_account_enabled: false,
        }
    }
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Extra {
    pub peer_approval_enabled: bool,
    pub user_approval_required: bool,
    pub network_traffic_logs_enabled: bool,
    pub network_traffic_logs_groups: Vec<String>,
    pub network_traffic_packet_counter_enabled: bool,
    /// 发给别的系统的记录里带上用户的名称和邮箱。
    pub user_email_mapping_enabled: bool,
}
impl Default for Extra {
    fn default() -> Self {
        Extra {
            peer_approval_enabled: false,
            // 有的身份服务谁都能注册，默认要管理员点头。
            user_approval_required: true,
            network_traffic_logs_enabled: false,
            network_traffic_logs_groups: vec![],
            network_traffic_packet_counter_enabled: false,
            user_email_mapping_enabled: false,
        }
    }
}
