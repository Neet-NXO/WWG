//! 状态目录里的文件：身份、网络状态、偏好设置。含有密钥的一律只有本用户可读，先写临时文件再改名。
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use wwg_base::{NOT_PUBLIC, Prefix};
use wwg_control::{Carrier, Offer};
use wwg_crypto::Identity;

/// 用户的选择。`wwg` 的各条命令修改它，后台服务立即采用并存盘。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Prefs {
    /// 加入时使用的设备名；空为主机名。
    pub name: String,
    /// 虚拟网卡名；空为自动。
    pub tun: String,
    /// 二层网卡（TAP），可以接入网桥。
    pub tap: bool,
    /// UDP 端口，0 为每次随机。
    pub port: u16,
    /// 双端直连的监听端：别人用哪些域名或地址找到本机，写进加入码；空为自动。
    pub hosts: Vec<String>,
    /// 接受 TCP、TLS 连接的端口，0 为不接受。只有公网可达的设备才有必要。
    pub tcp: u16,
    pub tls: u16,
    /// 接入哪些内网：成员名、NodeID 或网段；含 `*` 为全部。
    pub lans: Vec<String>,
    /// 控制台安排的内网里不要的：名称或编号，`*` 为全部。
    pub skip: Vec<String>,
    /// 听从控制台的安排，替别的设备转发内网和出口流量。
    pub serve: bool,
    /// 用谁做出口：成员名、NodeID，或控制台里的出口名；`auto` 为自动选。
    /// 空为不用，但控制台指定自动使用的除外；`off` 为一律不用。
    pub exit: String,
    /// 自定义路由表：各出口（成员名、NodeID，或表示直连的 [`DIRECT`]）负责哪些公网网段。
    /// 与全局出口互不依赖；网段重叠时以更具体的为准。
    pub exit_table: BTreeMap<String, Vec<Prefix>>,
    /// 从别的成员那里借来用的地址，例如它多出来的公网 IP，以及各是向谁借的（成员名或 NodeID）。
    pub borrow: BTreeMap<std::net::IpAddr, String>,
    /// 使用全局出口时，经出口向这些服务器查询域名；空为全部交给出口设备解析。
    pub exit_dns: Vec<std::net::IpAddr>,
    /// 使用出口时仍可直连本地网段。
    pub lan: bool,
    /// 出口失效时允许回落到本地直连。默认不允许，免得泄漏。
    pub fallback: bool,
    /// 允许使用的承载；空为全部。
    pub carriers: Vec<Carrier>,
    /// 向网络宣告的网段、出口、中继能力，经批准后生效。
    pub offer: Offer,
    /// 允许从这些网段主动连进隧道，例如热点的客户端、两地互联时本地的局域网。容器和虚拟机总是允许。
    pub inward: Vec<Prefix>,
    /// 当中继时，为每个成员转发的带宽上限，Mbps；0 为不限。
    pub relay_mbps: u32,
    /// 接受网络下发的 DNS。
    pub dns: bool,
    /// 允许从控制台让本机测速。
    pub remote_test: bool,
    /// 允许控制台让本机收集诊断资料：状态、设置、日志、路由和防火墙规则。
    pub remote_jobs: bool,
    /// 合规检查要求出示证书时，到哪个目录里找：证书和私钥都是 PEM 文件。
    pub certs: PathBuf,
    pub fec: bool,
    /// 每个对端的承载数上限，0 为默认。
    pub paths: usize,
    /// 请路由器映射端口。
    pub portmap: bool,
    /// TAP 模式下开启的组播和广播地址。
    pub groups: Vec<std::net::IpAddr>,
    /// 想附加的域名标签，例如 `db`；安装密钥准许时才生效。几台设备可以共用一个。
    pub labels: Vec<String>,
}
impl Default for Prefs {
    fn default() -> Self {
        Prefs {
            name: String::new(),
            tun: if cfg!(target_os = "macos") { "utun" } else { "wwg0" }.into(),
            tap: false,
            port: 0,
            hosts: vec![],
            tcp: 0,
            tls: 0,
            lans: vec![],
            skip: vec![],
            serve: true,
            exit: String::new(),
            exit_table: BTreeMap::new(),
            borrow: BTreeMap::new(),
            exit_dns: vec![],
            lan: true,
            fallback: false,
            carriers: vec![],
            offer: Offer::default(),
            inward: vec![],
            relay_mbps: 0,
            dns: true,
            remote_test: true,
            remote_jobs: false,
            certs: if cfg!(windows) { r"C:\ProgramData\wwg\certs" } else { "/etc/wwg/certs" }.into(),
            fec: true,
            paths: 0,
            portmap: true,
            groups: vec![],
            labels: vec![],
        }
    }
}
/// 自定义路由表里表示直连。成员不能叫这个名字，见 `Prefs::check`。
pub const DIRECT: &str = "direct";

impl Prefs {
    /// 这个地址是不是要借给别的成员。
    pub fn lends(&self, a: std::net::IpAddr) -> bool {
        self.offer.lend.iter().any(|p| p.contains(a))
    }
    /// 自定义路由表里的网段是否合适：只能是公网的一部分，而且不重复。借出、借入的地址要能单独使用。
    pub fn check(&self) -> Result<(), String> {
        let odd = |a: &std::net::IpAddr| match a {
            std::net::IpAddr::V4(a) => a.is_unspecified() || a.is_loopback() || a.is_multicast() || a.is_link_local() || a.is_broadcast(),
            std::net::IpAddr::V6(a) => a.is_unspecified() || a.is_loopback() || a.is_multicast() || a.is_unicast_link_local(),
        };
        if let Some(a) = self.offer.lend.iter().map(|p| p.addr).chain(self.borrow.keys().copied()).find(odd) {
            return Err(format!("{a} 不能借给别的设备用"));
        }
        if let Some(a) = self.borrow.keys().find(|a| self.offer.lend.iter().any(|p| p.contains(**a))) {
            return Err(format!("{a} 是本机自己要借出的，不能同时又借来"));
        }
        let mut seen = std::collections::HashMap::new();
        for (via, nets) in &self.exit_table {
            for n in nets {
                if n.is_default() {
                    return Err("全部流量走一个出口，请用 wwg exit use".into());
                }
                if via != DIRECT && NOT_PUBLIC.iter().any(|p| p.covers(n)) {
                    return Err(format!("{n} 不是公网地址，出口不会转发。接入成员的内网请用 wwg lan use"));
                }
                if let Some(old) = seen.insert(*n, via) {
                    return Err(format!("{n} 写了两次：{old} 和 {via}"));
                }
            }
        }
        Ok(())
    }
    pub fn allows(&self, c: Carrier) -> bool {
        self.carriers.is_empty() || self.carriers.contains(&c)
    }
}

/// 默认的状态目录。
pub fn default_dir(name: &str) -> io::Result<PathBuf> {
    #[cfg(windows)]
    return Ok(crate::win::program_data()?.join(name));
    #[cfg(not(windows))]
    Ok(Path::new(if cfg!(target_os = "macos") { "/Library/Application Support" } else { "/var/lib" }).join(name))
}

pub struct Dir(pub PathBuf);
impl Dir {
    pub fn open(path: &Path) -> io::Result<Dir> {
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(std::fs::DirBuilder::new().recursive(true), 0o700).create(path)?;
        #[cfg(windows)]
        crate::win::make_dir(path)?;
        Ok(Dir(path.into()))
    }
    pub fn read(&self, name: &str) -> io::Result<Option<Vec<u8>>> {
        match std::fs::read(self.0.join(name)) {
            Ok(b) => Ok(Some(b)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }
    pub fn text(&self, name: &str) -> io::Result<Option<String>> {
        let bad = |_| io::Error::new(io::ErrorKind::InvalidData, format!("{name} 不是文本文件"));
        self.read(name)?.map(|b| String::from_utf8(b).map_err(bad)).transpose()
    }
    pub fn write(&self, name: &str, data: &[u8]) -> io::Result<()> {
        let tmp = self.0.join(format!(".{name}.tmp"));
        let done = self.put(&tmp, data).and_then(|()| std::fs::rename(&tmp, self.0.join(name)));
        if done.is_err() {
            // 写了一半的占着空间，里面还可能有密钥。
            let _ = std::fs::remove_file(&tmp);
        } else if cfg!(unix) {
            // 目录也要落盘，否则断电之后又是原来的内容。有的文件系统不支持，不算失败。
            let _ = std::fs::File::open(&self.0).and_then(|d| d.sync_all());
        }
        done
    }
    fn put(&self, tmp: &Path, data: &[u8]) -> io::Result<()> {
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
        let mut f = o.open(tmp)?;
        f.write_all(data)?;
        f.sync_all()
    }
    pub fn remove(&self, name: &str) {
        let _ = std::fs::remove_file(self.0.join(name));
    }
    /// 本机的身份，第一次用到时生成。
    pub fn identity(&self) -> io::Result<Identity> {
        if let Some(b) = self.read("identity")? {
            let seed = b.as_slice().try_into().map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "身份文件 identity 的长度不对"))?;
            return Ok(Identity::from_seed(seed));
        }
        let id = Identity::generate();
        self.write("identity", id.seed())?;
        Ok(id)
    }
    /// TLS 监听用的自签名证书和私钥，在同一个文件里；第一次用时生成，此后不变。
    pub fn certificate(&self, names: &[String]) -> io::Result<(PathBuf, PathBuf)> {
        const FILE: &str = "tls.pem";
        if self.read(FILE)?.is_none() {
            self.write(FILE, wwg_carrier::self_signed(names)?.as_bytes())?;
        }
        let at = self.0.join(FILE);
        Ok((at.clone(), at))
    }
    pub fn prefs(&self) -> io::Result<Prefs> {
        let Some(s) = self.text("prefs.json")? else { return Ok(Prefs::default()) };
        serde_json::from_str(&s).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("设置文件 prefs.json 损坏：{e}")))
    }
    pub fn save_prefs(&self, p: &Prefs) -> io::Result<()> {
        self.write("prefs.json", &serde_json::to_vec_pretty(p).expect("设置总能写成 JSON"))
    }
}

pub fn host_name() -> String {
    #[cfg(unix)]
    {
        let mut b = [0u8; 256];
        // 安全性：缓冲区长度如实传入，留了结尾的零。
        if unsafe { libc::gethostname(b.as_mut_ptr().cast(), b.len() - 1) } == 0 {
            let n = b.iter().position(|x| *x == 0).unwrap_or(0);
            return String::from_utf8_lossy(&b[..n]).split('.').next().unwrap_or("").into();
        }
    }
    std::env::var("COMPUTERNAME").unwrap_or_else(|_| "device".into())
}
pub fn platform() -> String {
    format!("{} {}", std::env::consts::OS, std::env::consts::ARCH)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn replaced_whole_or_not_at_all() {
        let d = Dir::open(&std::env::temp_dir().join(format!("wwg-files-{}", std::process::id()))).unwrap();
        d.write("a", b"1").unwrap();
        d.write("a", b"22").unwrap();
        assert_eq!(d.text("a").unwrap().unwrap(), "22");
        // 换不上去时，不留下写好的临时文件
        std::fs::create_dir_all(d.0.join("b/c")).unwrap();
        assert!(d.write("b", b"secret").is_err());
        let left: Vec<_> = std::fs::read_dir(&d.0).unwrap().map(|e| e.unwrap().file_name()).filter(|n| n.to_string_lossy().starts_with('.')).collect();
        assert!(left.is_empty(), "{left:?}");
        std::fs::remove_dir_all(&d.0).unwrap();
    }
}
