//! 控制消息。线上每条为 `长度 u32 大端 | JSON`，JSON 里的 `t` 是消息名。
//! 为了以后能扩展：多出的字段忽略，缺少的字段取默认值，不认识的消息解析成 `Unknown`。
use crate::bundle::{Collect, Piece};
use crate::codec::{b64, key, known, serde_text};
use crate::flow::Flow;
use crate::live::{Links, Outcome, Sample, Trial};
use crate::map::{Mac, Member};
use crate::proof::Proofs;
use crate::view::LOOK;
use serde::{Deserialize, Deserializer, Serialize, de::DeserializeOwned};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use wwg_base::Prefix;
use wwg_crypto::{Cipher, Key, NodeId, hash};

/// 控制器发出的消息最长这么多。
pub const MAX_NOTICE: usize = 1 << 20;
/// 成员发出的消息都不长；收得紧一些，免得很多来客一起占用控制器的内存。
pub const MAX_REQUEST: usize = 64 << 10;
/// 一个成员最多宣告的网段、登记的桥接设备和报告的端点；多出的略去。
pub const ROUTES: usize = 64;
pub const BRIDGE: usize = 512;
pub const ENDPOINTS: usize = 16;
/// 一个成员最多借用的地址。
pub const LOANS: usize = 16;
/// 一台设备最多报告的网卡地址。
pub const NICS: usize = 32;
/// 一次最多索取的公钥个数。
pub const KEYS: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Carrier {
    Udp,
    Tcp,
    Tls,
    /// 原生 IP。
    Raw,
}
const CARRIERS: [(Carrier, &str); 4] = [(Carrier::Udp, "udp"), (Carrier::Tcp, "tcp"), (Carrier::Tls, "tls"), (Carrier::Raw, "raw")];
impl Carrier {
    /// 加入码里的编号。
    pub(crate) fn code(self) -> Option<u8> {
        (self != Carrier::Raw).then_some(self as u8)
    }
    pub(crate) fn from_code(c: u8) -> Option<Carrier> {
        CARRIERS[..3].get(c as usize).map(|x| x.0)
    }
}
impl fmt::Display for Carrier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(CARRIERS[*self as usize].1)
    }
}
impl FromStr for Carrier {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        let hit = CARRIERS.iter().find(|x| x.1.eq_ignore_ascii_case(s));
        hit.map(|x| x.0).ok_or_else(|| format!("没有这种承载：{s}（可用 udp、tcp、tls、raw）"))
    }
}

/// 节点的一个端点，写作 `udp://1.2.3.4:5678`。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Endpoint {
    pub carrier: Carrier,
    pub addr: SocketAddr,
}
impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}://{}", self.carrier, self.addr)
    }
}
impl FromStr for Endpoint {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        let (c, a) = s.split_once("://").ok_or_else(|| format!("端点格式不对：{s}"))?;
        Ok(Endpoint { carrier: c.parse()?, addr: a.parse().map_err(|_| format!("端点格式不对：{s}"))? })
    }
}
serde_text!(Carrier, Endpoint);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Nat {
    /// 有公网地址，外面可以直接连入。
    Open,
    /// NAT1 到 NAT3：对不同的目的地址，外部端口不变。
    Cone,
    /// NAT4：每个目的地址的外部端口都不同。
    Symmetric,
    #[default]
    #[serde(other)]
    Unknown,
}

fn none(x: &i16) -> bool {
    *x == 0
}
/// 怎样连到一个节点。
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Reach {
    #[serde(with = "known")]
    pub at: Vec<Endpoint>,
    pub nat: Nat,
    /// NAT4 分配外部端口的步长，没有规律时为 0。双方都是 NAT4 时据此预测端口。
    #[serde(skip_serializing_if = "none")]
    pub step: i16,
    /// 该节点能用的承载。
    #[serde(with = "known")]
    pub carriers: Vec<Carrier>,
}

/// 能当出口的地址族。`v6` 为假时，使用者必须阻断 IPv6 默认路由。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Exit {
    pub v4: bool,
    pub v6: bool,
}
impl Exit {
    pub fn any(&self) -> bool {
        self.v4 || self.v6
    }
    pub(crate) fn none(&self) -> bool {
        !self.any()
    }
}

/// 节点宣告自己能提供什么。批准之后才写进成员表。
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Offer {
    pub routes: Vec<Prefix>,
    pub exit: Exit,
    pub relay: bool,
    /// 可以借给别的成员使用的地址，例如多出来的公网 IP。
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub lend: Vec<Prefix>,
    /// 想借来自己用的地址。
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub borrow: Vec<Loan>,
}

/// 从别的成员那里借来的一个地址：借用者把它配在自己的隧道网卡上，经出借者收发，不做地址转换。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Loan {
    pub ip: IpAddr,
    /// 谁借出的。
    pub via: NodeId,
}

/// 看不见，或者会改变终端显示的字符：控制字符、换行，以及零宽、方向控制等格式字符（Unicode 的 Cc、Cf、Zl、Zp）。
fn hidden(c: char) -> bool {
    let format = matches!(c,
        '\u{ad}' | '\u{600}'..='\u{605}' | '\u{61c}' | '\u{6dd}' | '\u{70f}' | '\u{890}' | '\u{891}' | '\u{8e2}' | '\u{180e}'
        | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{fff9}'..='\u{fffb}'
        | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}');
    format || c.is_control()
}
pub(crate) fn clean(s: &str, most: usize) -> String {
    s.chars().filter(|c| !hidden(*c)).take(most).collect()
}
/// 视图里的名称、路径要参与核对散列，不能在解析时改，显示之前再清理。
pub fn plain(s: &str) -> String {
    clean(s, 1000)
}
/// 只用来显示的名称、说明：去掉看不见的字符，限制长度。
pub(crate) fn clip(s: &str) -> String {
    clean(s, 64)
}
/// 对方给的、要显示给用户看的文字，解析时就清理好，后面各处不必再逐个留意。
fn text<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    Ok(clean(&String::deserialize(d)?, 200))
}

/// 可用的中继。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Relay {
    pub id: NodeId,
    #[serde(with = "known")]
    pub at: Vec<Endpoint>,
}

/// 网络的公共设置，由控制器下发。
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Net {
    #[serde(deserialize_with = "text")]
    pub name: String,
    pub pool: Option<Prefix>,
    pub dns: Vec<IpAddr>,
    pub search: Vec<String>,
    pub fec: bool,
    #[serde(with = "known")]
    pub carriers: Vec<Carrier>,
    /// 控制器上的反射端口（UDP）：经不同端口看到的来源端口不一样，就是 NAT4。
    pub reflect: Vec<u16>,
    pub relays: Vec<Relay>,
}

/// 一把网络混淆密钥。时间用相对的秒数，因为有的设备时钟不准。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NokInfo {
    pub id: u32,
    #[serde(with = "key")]
    pub key: Key,
    /// 多少秒后启用（用于发送）；收到后立即可以用来接收。
    #[serde(default)]
    pub after: u32,
    /// 还能用多少秒；没有就是不限。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub left: Option<u32>,
}

/// 成员表的更新。太大时拆成几条，`more` 为真表示后面还有，签名在最后一条里。
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Update {
    pub version: u64,
    /// 在哪个版本上改；0 为全量。
    pub base: u64,
    /// 有效期，Unix 秒。
    pub expires: u64,
    pub changed: Vec<Member>,
    pub removed: Vec<NodeId>,
    pub more: bool,
    /// 启用控制台之后才有，此时成员只是收件人看得见的那些。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sheet: Option<Part>,
    #[serde(with = "b64")]
    pub sig: Vec<u8>,
}

/// 收件人自己的视图，和它在签名里的位置，见 `sheet` 模块。
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Part {
    /// [`View<u32>`](crate::View) 的 JSON。没有变化时略去；太长时和成员记录一样拆开。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub view: Option<String>,
    #[serde(with = "b64")]
    pub path: Vec<u8>,
}
/// 成员手里有什么：看得见哪些成员、视图是哪一份，都只给出散列。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Held {
    #[serde(with = "b64")]
    pub members: [u8; 32],
    #[serde(with = "b64")]
    pub view: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Join {
    pub name: String,
    #[serde(default)]
    pub platform: String,
    #[serde(with = "b64")]
    pub kem: Vec<u8>,
    #[serde(with = "b64")]
    pub dsa: Vec<u8>,
    pub cipher: Cipher,
    /// 对 [`join_digest`] 的签名。
    #[serde(with = "b64")]
    pub sig: Vec<u8>,
}
/// 加入请求的签名内容。含握手散列，因此别处的签名搬不过来。
pub fn join_digest(handshake: &[u8; 32], kem: &[u8], dsa: &[u8]) -> [u8; 32] {
    hash(&[b"join", handshake, kem, dsa])
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Hello {
    /// 已有的成员表版本，没有为 0。
    #[serde(default)]
    pub version: u64,
    /// 要求重发全量。
    #[serde(default)]
    pub full: bool,
    /// 已有的成员表只是自己看得见的那部分时才有。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held: Option<Held>,
    /// 已有的最新 NOK 编号。
    #[serde(default)]
    pub nok: u32,
    #[serde(default)]
    pub platform: String,
    pub cipher: Cipher,
    #[serde(default)]
    pub offer: Offer,
    #[serde(default)]
    pub reach: Reach,
}

/// 设备的资料。都是它自己说的，只供控制台显示和做合规检查。
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Info {
    pub hostname: String,
    /// 系统的名称和版本，例如 `Ubuntu 24.04`。
    pub os: String,
    pub kernel: String,
    /// 本程序的版本。
    pub version: String,
    pub serial: String,
    /// 各网卡的地址、前缀长度和 MAC。
    pub nics: Vec<(IpAddr, u8, Mac)>,
    /// 想附加的域名标签。
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub labels: Vec<String>,
    /// 视图的 `look` 里正在运行的那些程序。
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub running: Vec<String>,
    /// 不许从控制台让它测速。
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub no_test: bool,
    /// 允许控制台让它收集诊断资料。
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub jobs: bool,
}
/// 附加的域名标签最多几个。
pub const LABELS: usize = 32;
/// 能不能附加在设备域名后缀前面：几段字母、数字、短横线和下划线，开头可以是 `*.`。
pub fn label(s: &str) -> bool {
    let ok = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_';
    let part = |p: &str| p.len() < 64 && p.starts_with(ok) && p.ends_with(ok) && p.chars().all(|c| ok(c) || c == '-');
    s.len() <= 128 && s.strip_prefix("*.").unwrap_or(s).split('.').all(part)
}
impl Info {
    pub(crate) fn trim(&mut self) {
        for s in [&mut self.hostname, &mut self.os, &mut self.kernel, &mut self.version, &mut self.serial] {
            *s = clip(s);
        }
        self.nics.truncate(NICS);
        self.labels.retain(|l| label(l));
        self.labels.truncate(LABELS);
        self.running.truncate(LOOK);
    }
}

/// 成员发给控制器。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum Request {
    Join(Join),
    /// 每次连上时发；加密偏好或宣告的内容变了也重发。
    Hello(Hello),
    /// 端点或 NAT 类型变了。
    Endpoints(Reach),
    /// 桥接节点物理侧的全部 (IP, MAC)，整体替换上次的。管理员准许该成员桥接之后才写进成员表。
    Bridge {
        hosts: Vec<(IpAddr, Mac)>,
    },
    /// 想和某节点直连。
    Connect {
        to: NodeId,
    },
    /// 索取 KEM 公钥，一次最多 [`KEYS`] 个。
    Keys {
        ids: Vec<NodeId>,
    },
    /// 启用了控制台时，每次连上发一次，变了再发。
    Info(Info),
    /// 流量记录，一次最多 [`crate::flow::FLOWS`] 条。`lost` 是太多而没有记下的条数。
    Flows {
        flows: Vec<Flow>,
        #[serde(default)]
        lost: u64,
    },
    /// 即时指标，见 [`Notice::Watch`]。
    Links(Links),
    Sample {
        id: String,
        #[serde(flatten)]
        sample: Sample,
    },
    /// 测速结束。没有结果时 `error` 说明原因。
    Tested {
        id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        outcome: Option<Outcome>,
    },
    /// 诊断资料的一段，见 [`Notice::Collect`]。
    Piece(Piece),
    /// 按 [`crate::View::prove`] 出示的证书。
    Proofs(Proofs),
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Welcome {
    /// 控制器的 ML-DSA 公钥，用来核对成员表。
    #[serde(with = "b64")]
    pub dsa: Vec<u8>,
    pub noks: Vec<NokInfo>,
    pub net: Net,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Peer {
    pub id: NodeId,
    /// 是否连着控制器。为假时端点是最后一次报告的，仍可一试。
    #[serde(default)]
    pub online: bool,
    #[serde(default)]
    pub reach: Reach,
    /// 双方收到的中继列表相同，都从第一个试起。
    #[serde(default)]
    pub relays: Vec<Relay>,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PublicKey {
    pub id: NodeId,
    #[serde(with = "b64")]
    pub kem: Vec<u8>,
}

/// 控制器发给成员。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum Notice {
    /// 等待管理员批准。
    Pending,
    Denied {
        #[serde(deserialize_with = "text")]
        reason: String,
    },
    /// 现在不能接纳，随即断开；过一会儿再来可能就行了。
    Later {
        #[serde(deserialize_with = "text")]
        reason: String,
    },
    /// 已批准。随后是成员表全量。
    Welcome(Welcome),
    Map(Update),
    /// 谁在线：第 i 位（低位在前）对应该版本成员表里按 id 排序的第 i 个成员。
    Online {
        version: u64,
        #[serde(with = "b64")]
        bits: Vec<u8>,
    },
    /// 当前可用的全部 NOK，整体替换。
    Nok {
        keys: Vec<NokInfo>,
    },
    Net(Net),
    /// 对方的端点。双方同时收到，随即互相打洞。
    Peer(Peer),
    /// 对 Connect 或 Keys 的答复：办不到。
    NoPeer {
        id: NodeId,
        #[serde(deserialize_with = "text")]
        reason: String,
    },
    Keys {
        keys: Vec<PublicKey>,
    },
    /// 接下来的 `secs` 秒里每秒报一次各条线路；`full` 要求从头报起。
    Watch {
        secs: u32,
        #[serde(default)]
        full: bool,
    },
    /// 与某个成员测速。
    Test(Trial),
    TestStop {
        id: String,
    },
    /// 收集诊断资料，打好以后交来第一段。
    Collect(Collect),
    /// 从这里接着交。
    More {
        id: String,
        at: u64,
    },
    /// 不要了。
    Enough {
        id: String,
    },
    /// 已被移出网络。
    Removed {
        #[serde(deserialize_with = "text")]
        reason: String,
    },
    #[serde(other)]
    Unknown,
}

/// 加上长度，成为可以直接写进流的字节。
pub fn encode(msg: &impl Serialize) -> Vec<u8> {
    let mut out = vec![0; 4];
    serde_json::to_writer(&mut out, msg).expect("控制消息总能写成 JSON");
    let n = (out.len() - 4) as u32;
    out[..4].copy_from_slice(&n.to_be_bytes());
    out
}

/// 从字节流里切出一条条消息。
pub struct Framer {
    buf: Vec<u8>,
    at: usize,
    max: usize,
}
impl Framer {
    pub fn new(max: usize) -> Framer {
        Framer { buf: vec![], at: 0, max }
    }
    pub fn push(&mut self, data: &[u8]) {
        self.buf.drain(..self.at);
        self.at = 0;
        self.buf.extend_from_slice(data);
    }
    /// 下一条完整的消息；内容不合格式时为 `Some(None)`，跳过即可。长度超过上限时返回错误，这条流不能再用。
    /// 每次 push 之后都要取到 `None` 为止，内存占用因此不超过一条消息加一次 push 的长度。
    pub fn pop<T: DeserializeOwned>(&mut self) -> Result<Option<Option<T>>, TooLong> {
        let rest = &self.buf[self.at..];
        let Some((n, rest)) = rest.split_first_chunk() else {
            if rest.is_empty() {
                (self.buf, self.at) = (vec![], 0); // 空闲时不占内存
            }
            return Ok(None);
        };
        let n = u32::from_be_bytes(*n) as usize;
        if n > self.max {
            return Err(TooLong);
        }
        let Some(body) = rest.get(..n) else { return Ok(None) };
        self.at += 4 + n;
        Ok(Some(serde_json::from_slice(body).ok()))
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TooLong;

#[cfg(test)]
mod tests {
    use super::*;
    use wwg_base::Rng;

    fn parse<T: DeserializeOwned>(s: &str) -> T {
        serde_json::from_str(s).unwrap()
    }
    #[test]
    fn forward_compatible() {
        assert_eq!(parse::<Request>(r#"{"t":"teleport","to":[1,{"a":2}]}"#), Request::Unknown);
        assert_eq!(parse::<Notice>(r#"{"x":1,"t":"someday"}"#), Notice::Unknown);
        // 多出的字段、新的承载和 NAT 类型
        let r = r#"{"t":"endpoints","at":["udp://1.2.3.4:5","quic://1.2.3.4:5"],"nat":"weird","carriers":["tls","quic"],"z":0}"#;
        let want = Reach { at: vec!["udp://1.2.3.4:5".parse().unwrap()], nat: Nat::Unknown, step: 0, carriers: vec![Carrier::Tls] };
        assert_eq!(parse::<Request>(r), Request::Endpoints(want));
        // 缺少的字段
        let Request::Hello(h) = parse(r#"{"t":"hello","cipher":"aes"}"#) else { panic!() };
        assert_eq!((h.version, h.offer, h.reach), (0, Offer::default(), Reach::default()));
        assert_eq!(parse::<Notice>(r#"{"t":"pending"}"#), Notice::Pending);
        assert_eq!(serde_json::to_string(&Notice::Pending).unwrap(), r#"{"t":"pending"}"#);
    }
    #[test]
    fn labels() {
        for good in ["db", "vpc-1", "*.web", "a_b.c", "1", "xn--fiq228c"] {
            assert!(label(good), "{good}");
        }
        for bad in ["", "*", "*.", "a.", ".a", "-a", "a-", "A", "a b", "数据库", "a.*.b", "**.a", "a..b", &"a".repeat(64), &["a"; 70].join(".")] {
            assert!(!label(bad), "{bad}");
        }
        let mut i = Info { labels: vec!["db".into(), "a b".into()], running: vec!["/x".into(); LOOK + 1], ..Default::default() };
        i.trim();
        assert_eq!((i.labels, i.running.len()), (vec!["db".to_string()], LOOK));
    }
    /// 控制器给的文字会打印到终端上：不能带控制序列和方向控制符，也不能太长。
    #[test]
    fn text_is_cleaned() {
        let evil = "\u{1b}]52;c;eA==\u{7}好\u{202e}cba\u{2066}\u{200b}\u{9b}2J\n\u{2028}é";
        let want = "]52;c;eA==好cba2Jé";
        for (n, field) in [
            (Notice::Denied { reason: evil.into() }, "reason"),
            (Notice::Later { reason: evil.into() }, "reason"),
            (Notice::Removed { reason: evil.into() }, "reason"),
            (Notice::NoPeer { id: NodeId([1; 32]), reason: evil.into() }, "reason"),
            (Notice::Net(Net { name: evil.into(), ..Default::default() }), "name"),
        ] {
            let got: Notice = parse(&serde_json::to_string(&n).unwrap());
            assert_eq!(serde_json::to_value(got).unwrap()[field], want);
        }
        let Notice::Denied { reason } = parse(&serde_json::to_string(&Notice::Denied { reason: "长".repeat(5000) }).unwrap()) else { panic!() };
        assert_eq!(reason.chars().count(), 200);
        assert_eq!((clip(evil), clip(&"长".repeat(99)).chars().count()), (want.into(), 64));
    }
    #[test]
    fn framing() {
        let msgs: Vec<Request> = (0..50).map(|i| Request::Connect { to: NodeId([i; 32]) }).collect();
        let bytes: Vec<u8> = msgs.iter().flat_map(encode).collect();
        let (mut f, mut got, mut rng, mut at) = (Framer::new(200), vec![], Rng(1), 0);
        while at < bytes.len() {
            let n = (rng.below(300) as usize).min(bytes.len() - at);
            f.push(&bytes[at..at + n]);
            at += n;
            while let Some(m) = f.pop::<Request>().unwrap() {
                got.push(m.unwrap());
            }
        }
        assert_eq!(got, msgs);
        assert_eq!(f.buf.capacity(), 0);
        // 内容不对只跳过这一条；长度过大则放弃整条流
        f.push(&[&[0, 0, 0, 2][..], b"{]", &[0, 0, 0, 200], &[b' '; 200], &encode(&msgs[0]), &[0, 0, 0, 201]].concat());
        assert_eq!(f.pop::<Request>(), Ok(Some(None)));
        assert_eq!(f.pop::<Request>(), Ok(Some(None)));
        assert_eq!(f.pop::<Request>(), Ok(Some(Some(msgs[0].clone()))));
        assert_eq!(f.pop::<Request>(), Err(TooLong));
    }
    #[test]
    fn random_input() {
        let mut rng = Rng(2);
        let peer = Peer { id: NodeId([1; 32]), online: true, reach: parse(r#"{"at":["tcp://[::1]:5"]}"#), relays: vec![] };
        let good = [encode(&Notice::Peer(peer)), encode(&Request::Keys { ids: vec![NodeId([2; 32]); 3] })];
        for i in 0..20_000 {
            let mut b = good[i % 2].clone();
            for _ in 0..1 + rng.below(4) {
                let at = 4 + rng.below(b.len() as u64 - 4) as usize;
                b[at] = b" {}[]\",:0e-1\\utn\xff"[rng.below(17) as usize];
            }
            let mut f = Framer::new(MAX_REQUEST);
            f.push(&b);
            let _ = (f.pop::<Notice>(), f.pop::<Notice>());
            f = Framer::new(1000);
            f.push(&(0..rng.below(100)).map(|_| rng.next() as u8 & if rng.below(2) == 0 { 1 } else { 255 }).collect::<Vec<_>>());
            for _ in 0..30 {
                let _ = f.pop::<Request>();
            }
        }
        // 层层嵌套不能耗尽栈
        let mut f = Framer::new(MAX_NOTICE);
        f.push(&encode(&"x"));
        let deep = [r#"{"t":"someday","x":"#.as_bytes(), &[b'['; 500_000]].concat();
        f.push(&[&(deep.len() as u32).to_be_bytes()[..], &deep].concat());
        assert_eq!((f.pop::<Notice>(), f.pop::<Notice>()), (Ok(Some(None)), Ok(Some(None))));
    }
}
