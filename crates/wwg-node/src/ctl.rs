//! 控制器：批准成员、下发成员表、交换端点；兼作默认中继和反射端口。没有虚拟网卡，不需要管理员权限。
use crate::api::Api;
use crate::client::{open_main, raise_files, unix};
use crate::core::Core;
use crate::files::Dir;
use crate::hub::Hub;
use crate::memo::Memo;
pub use crate::web::Console;
use crate::web::Web;
use serde::{Deserialize, Serialize};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use wwg_base::{now, random_below};
use wwg_carrier::{Kind, NetOpts};
use wwg_control::{Address, Carrier, Controller, Endpoint, Host, Settings, Site};
use wwg_crypto::{Cipher, NodeId};
use wwg_link::Tuning;

const FILE: &str = "network.json";
const SITE: &str = "site.json";

/// 本机监听的端口，初始化时选定，写进加入码，此后不变。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Ports {
    pub udp: u16,
    /// 0 为不监听。
    pub tcp: u16,
    pub tls: u16,
    pub reflect: [u16; 2],
    /// 兼作中继，以及每个成员的带宽上限（Mbps，0 为不限）。
    pub relay: bool,
    pub quota: u32,
    /// TLS 监听用的证书和私钥（PEM）；没有就自签。
    pub cert: Option<(PathBuf, PathBuf)>,
    pub web: Console,
}
impl Default for Ports {
    fn default() -> Self {
        // 随机选，免得成为特征。避开系统分配临时端口的范围。
        let mut p: Vec<u16> = vec![];
        while p.len() < 3 {
            let x = 10_000 + random_below(20_000) as u16;
            if !p.contains(&x) {
                p.push(x);
            }
        }
        Ports { udp: p[0], tcp: 0, tls: 0, reflect: [p[1], p[2]], relay: true, quota: 0, cert: None, web: Console::default() }
    }
}

/// 建立一个新的网络。hosts 是控制器的对外域名或地址。
pub fn init(state: &std::path::Path, hosts: &[String], mut settings: Settings, ports: Ports) -> Result<(), String> {
    let e = |e: io::Error| e.to_string();
    let dir = Dir::open(state).map_err(e)?;
    if dir.read(FILE).map_err(e)?.is_some() {
        return Err(format!("{} 里已经有一个网络", state.display()));
    }
    for h in hosts {
        let h = if h.contains(':') && !h.starts_with('[') { format!("[{h}]") } else { h.clone() };
        for (c, port) in [("udp", ports.udp), ("tcp", ports.tcp), ("tls", ports.tls)] {
            if port != 0 {
                settings.addrs.push(format!("{c}://{h}:{port}").parse::<Address>()?);
            }
        }
    }
    let mut c = Controller::new(Arc::new(dir.identity().map_err(e)?), unix(), settings)?;
    dir.write(FILE, c.save().as_bytes()).map_err(e)?;
    dir.write(SITE, &serde_json::to_vec_pretty(&ports).expect("总能写成 JSON")).map_err(e)
}

/// 修改网页控制台的设置，下次启动时生效。
pub fn set_console(state: &std::path::Path, f: impl FnOnce(&mut Console)) -> Result<Console, String> {
    let e = |e: io::Error| e.to_string();
    let dir = Dir::open(state).map_err(e)?;
    let text = dir.text(SITE).map_err(e)?.ok_or("还没有建立网络，请先运行 wwg-ctl init")?;
    let mut ports: Ports = serde_json::from_str(&text).map_err(|e| format!("{SITE} 损坏：{e}"))?;
    f(&mut ports.web);
    dir.write(SITE, &serde_json::to_vec_pretty(&ports).expect("总能写成 JSON")).map_err(e)?;
    Ok(ports.web)
}

pub struct Ctl {
    core: Core,
    hub: Hub,
    dir: Dir,
    memo: Memo,
    api: Api,
    web: Web,
}

impl Ctl {
    pub fn new(state: PathBuf, socket: PathBuf) -> io::Result<Ctl> {
        let dir = Dir::open(&state)?;
        let bad = |e: String| io::Error::new(io::ErrorKind::InvalidData, e);
        let id = Arc::new(dir.identity()?);
        let mut hub = Hub::load(id.clone(), &dir, FILE)?.ok_or_else(|| bad("还没有建立网络，请先运行 wwg-ctl init".into()))?;
        let ports: Ports = match dir.text(SITE)? {
            Some(s) => serde_json::from_str(&s).map_err(|e| bad(format!("{SITE} 损坏：{e}")))?,
            None => return Err(bad(format!("缺少 {SITE}"))),
        };
        raise_files();
        let cert = match &ports.cert {
            None if ports.tls != 0 => {
                let name = |a: &Address| match &a.host {
                    Host::Ip(ip) => ip.to_string(),
                    Host::Name(n) => n.clone(),
                };
                let tls = hub.c.settings().addrs.iter().filter(|a| a.carrier == Carrier::Tls);
                Some(dir.certificate(&tls.map(name).collect::<Vec<_>>())?)
            }
            given => given.clone(),
        };
        let opts = NetOpts { cert, ..Default::default() };
        let mut core = Core::new(id, hub.c.map().net(), Cipher::best(), opts, Tuning { max_paths: 16, ..Default::default() })?;
        let memo = Memo::load(&dir, &mut core)?;
        core.nat.kind = wwg_proto::nat::Kind::Open;
        open_main(&mut core, ports.udp)?;
        for (kind, port) in [(Kind::Tcp, ports.tcp), (Kind::Tls, ports.tls)] {
            if port != 0 {
                core.listen(kind, (Ipv4Addr::UNSPECIFIED, port).into())?;
                let _ = core.listen(kind, (Ipv6Addr::UNSPECIFIED, port).into());
            }
        }
        for port in ports.reflect {
            for any in [SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)), (Ipv6Addr::UNSPECIFIED, port).into()] {
                if let Ok(s) = core.open_udp(any)
                    && let Some(x) = core.socks.get_mut(&s)
                {
                    x.reflect = true;
                }
            }
        }
        core.relay.on = ports.relay;
        core.relay.quota = ports.quota as f64 * 125e3;
        let relay = if ports.relay { relay_ends(&hub.c.settings().addrs, ports.udp) } else { vec![] };
        let site = Site { reflect: ports.reflect.to_vec(), relay };
        let api = Api::open(&socket, core.net.waker())?;
        let web = Web::open(&dir, api.line(), &ports.web, &hub.c.settings().addrs)?;
        hub.set_site(site);
        web.views(&mut hub);
        hub.start(&mut core, &dir)?;
        Ok(Ctl { core, hub, dir, memo, api, web })
    }

    pub fn waker(&self) -> wwg_carrier::Waker {
        self.core.net.waker()
    }
    pub fn run(mut self, stop: impl Fn() -> bool) -> io::Result<()> {
        let Ctl { core, hub, dir, memo, api, web } = &mut self;
        while !stop() {
            let limit = hub.timers(now(), core, dir)?;
            if hub.polled() {
                web.sync(hub, core);
            }
            core.turn(limit);
            let t = now();
            while let Some(e) = core.notes.pop_front() {
                hub.on_note(core, dir, &e);
            }
            while let Some(call) = api.next() {
                if let Some(call) = hub.command(core, dir, call)? {
                    web.call(hub, call);
                }
            }
            hub.settle(t, core, dir)?;
            memo.poll(t, dir, core);
        }
        crate::service::notify("STOPPING=1");
        memo.finish(dir, core);
        Ok(())
    }
}

/// 控制器兼作中继时的端点。端点只能写地址；用域名的，成员连着控制器时本来就有到它的路径。
pub(crate) fn relay_ends(addrs: &[Address], udp: u16) -> Vec<Endpoint> {
    let ends = |a: &Address| match (&a.host, a.carrier) {
        (Host::Ip(ip), carrier) => Some(Endpoint { carrier, addr: SocketAddr::new(*ip, a.port) }),
        _ => None,
    };
    let relay: Vec<Endpoint> = addrs.iter().filter_map(ends).collect();
    if relay.is_empty() { vec![Endpoint { carrier: Carrier::Udp, addr: (Ipv4Addr::UNSPECIFIED, udp).into() }] } else { relay }
}

/// 命令行显示 NodeID 的前这么多位，足够区分。
pub const SHORT: usize = 10;
pub fn short(id: &NodeId) -> String {
    id.to_string().chars().take(SHORT).collect()
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::api::call;
    use serde_json::{Value, json};
    use std::sync::atomic::{AtomicBool, Ordering::Relaxed};

    /// 磁盘写不进去：不退出，改动也不能只在内存里生效；能写之后照常。
    #[test]
    fn survives_a_full_disk() {
        let dir = std::env::temp_dir().join(format!("wwg-ctl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        init(&dir, &["192.0.2.1".into()], Settings::default(), Ports::default()).unwrap();
        let (sock, stop) = (dir.join("sock"), AtomicBool::new(false));
        let ask = |cmd: &str| call(&sock, &json!({ "cmd": cmd }), |_| {});
        let codes = |v: Value| v["codes"].as_array().unwrap().len();
        let saved = || codes(serde_json::from_slice(&std::fs::read(dir.join(FILE)).unwrap()).unwrap());
        std::thread::scope(|s| {
            let run = s.spawn(|| Ctl::new(dir.clone(), sock.clone()).unwrap().run(|| stop.load(Relaxed)));
            while ask("codes").is_err() {
                assert!(!run.is_finished());
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            ask("new_code").unwrap();
            assert_eq!(saved(), 1);
            // 占住临时文件的名称，管理员也写不进去
            let block = dir.join(format!(".{FILE}.tmp"));
            std::fs::create_dir(&block).unwrap();
            for why in ["这次改动没有生效", "现在不能改动"] {
                let e = ask("new_code").unwrap_err();
                assert!(e.contains(why), "{e}");
                assert_eq!((codes(ask("codes").unwrap()), saved()), (1, 1));
            }
            assert!(ask("relay").unwrap()["unsaved"].is_string());
            std::fs::remove_dir(&block).unwrap();
            ask("new_code").unwrap();
            assert_eq!((codes(ask("codes").unwrap()), saved()), (2, 2));
            assert!(ask("relay").unwrap()["unsaved"].is_null());
            stop.store(true, Relaxed);
            let _ = ask("codes"); // 叫醒它
            run.join().unwrap().unwrap();
        });
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
