//! 成员：加入网络，按成员表与各成员通信，把本机的地址、路由、DNS 设好，执行 `wwg` 的命令。
use crate::api::{Api, Call};
use crate::certs::Certs;
use crate::core::{Core, Desk, Note};
use crate::dns::{Answer, Dns};
use crate::far::Learned;
use crate::files::{DIRECT, Dir, Prefs, host_name, platform};
use crate::guard::{Filter, Scope};
use crate::hub::Hub;
use crate::logs::log;
use crate::memo::Memo;
use crate::table::{NOWHERE, PeerId};
use crate::test::Test;
use serde_json::{Value, json};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::mpsc::{Receiver, Sender, TryRecvError, channel};
use wwg_base::{Prefix, is_public, now, rand_range, unix_ms};
use wwg_carrier::{Kind, NetOpts};
use wwg_control::view::Target;
use wwg_control::{Address, Carrier, Client, Endpoint, Event, Host as Name, Info, JoinCode, Loan, Local, Member, Offer, Reach};
use wwg_crypto::{Cipher, Identity, NodeId};
use wwg_link::Tuning;
use wwg_proto::ip;
use wwg_proto::nat::{self, Seen};
use wwg_tun::{Config, Exit, Forward, Host, Mode, NetConf, Tun, addresses};

mod gather;
mod listen;
mod live;
mod managed;

/// 本程序的套接字都带这个标记，路由规则据此让它们不进隧道。
pub const MARK: u32 = 0x5757_4700;
const NET_FILE: &str = "network.json";
/// 用出口而又不知道问谁时，把系统的 DNS 指到这里：留给文档用的地址，在隧道里不可达，查询不会漏到本地网络。
const NO_DNS: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53));
/// 问了反射端口之后，最多等这么久就下结论。
const LOOK: f64 = 2.0;

#[derive(Default)]
pub struct Options {
    pub state: PathBuf,
    pub socket: PathBuf,
    /// 不建虚拟网卡，只做中继。
    pub headless: bool,
    /// 节点在手机应用里运行时给出。
    pub app: Option<App>,
}

/// 手机上只有应用办得到的事，以及系统不让程序自己查的资料。
pub struct App {
    pub system: Arc<dyn System>,
    /// 见 [`NetOpts::protect`]。
    pub protect: Option<fn(i32) -> bool>,
    /// 设备名，没有用 `set` 另外起名时使用。
    pub name: String,
    /// 系统的名称和版本，例如 `Android 15`。
    pub os: String,
    pub kernel: String,
}

/// 由应用实现，会在几个线程里同时调用。
pub trait System: Send + Sync {
    /// 照 conf 建立网卡，节点用它换下原来的；现在的网卡还合用就返回 None。不要网卡时不调用，由节点直接关闭它。
    /// conf.exit 不为空而 addrs 为空，说明设了出口却不在网络里，此时要挡住全部流量。
    ///
    /// 配置变化时调用，此后在网络变化时和每隔几十秒再用同样的配置调用一次：上次可能没有做成，
    /// 本机直连的网段也可能变了。在节点的主线程里调用，要尽快返回。
    fn apply(&self, conf: &NetConf) -> io::Result<Option<Tun>>;
    /// 经原来的网络解析域名，不能用可能已经指向隧道的系统 DNS。
    fn resolve(&self, host: &str, port: u16) -> Vec<SocketAddr>;
    /// 原来的网络所用的 DNS 服务器。
    fn dns(&self) -> Vec<SocketAddr>;
}

/// 供别的线程使用。
#[derive(Clone)]
pub struct Handle {
    moved: Arc<AtomicBool>,
    waker: wwg_carrier::Waker,
}
impl Handle {
    /// 本机的网络可能变了，节点会自己比较。
    pub fn network_changed(&self) {
        self.moved.store(true, Relaxed);
        self.waker.wake();
    }
    /// 让 [`Node::run`] 马上再看一次该不该停下。
    pub fn wake(&self) {
        self.waker.wake();
    }
}

/// 与控制器的联系。
struct Control {
    /// 为空表示控制器就在本进程里：本机是双端直连的监听端。
    peer: Option<PeerId>,
    up: bool,
    /// 用第几把密钥联系：先 NOK，后加入密钥。
    key: usize,
    /// 解析好的地址。
    found: Vec<Endpoint>,
}
struct Joined {
    client: Client,
    control: Control,
}

pub struct Node {
    /// 替本机解析域名；本机当出口时，也代别人解析。要先于网卡（在 core 里）丢弃：地址没有了就叫不醒监听的线程。
    dns: Dns,
    core: Core,
    id: Arc<Identity>,
    dir: Dir,
    memo: Memo,
    prefs: Prefs,
    net: Option<Joined>,
    /// 本机是双端直连的监听端时，控制器在这里。
    hub: Option<Hub>,
    /// 还没有答复的 wwg listen。
    opening: Vec<listen::Opening>,
    host: Option<Host>,
    /// 有它时，网卡由应用建立，host 总是空的；conf 是最近一次交给它的配置。
    app: Option<App>,
    conf: NetConf,
    /// 上次设置本机网络时出的错，同样的不再报告。
    trouble: String,
    /// 经别的成员才能到达的域名，解析到了哪些地址。
    far: Learned,
    headless: bool,
    api: Api,
    /// 域名解析在别的线程里做。
    names: (Sender<Found>, Receiver<Found>),
    mapper: Option<wwg_carrier::portmap::Mapper>,
    /// 上次看到的映射得来的外部地址。
    mapped: Option<SocketAddr>,
    seen: Vec<Seen>,
    look: Option<f64>,
    /// 等控制器告诉本机的外部地址，看过几次了。
    looks: i32,
    /// 本机上次看到的地址和前缀长度，用来发现网络变化。
    local: Vec<(String, IpAddr, u8)>,
    /// 走默认路由时用的本机地址（IPv4、IPv6）；还没看过时为 None。
    from: Option<[Option<IpAddr>; 2]>,
    /// 系统通知说网络变了。
    moved: Arc<AtomicBool>,
    next_scan: f64,
    client_wake: f64,
    exit_now: Option<NodeId>,
    /// 交给系统的 DNS 服务器，空为没有改。
    resolvers: Vec<IpAddr>,
    /// 控制台给本机的规则；没有控制台时为空，成员之间全通。
    filter: Option<Filter>,
    /// 管理员要求记录的流量。
    scope: Option<Arc<Scope>>,
    /// 合规检查要看的程序里，正在运行的，见 [`View::look`](wwg_control::view::View::look)。
    running: Vec<String>,
    certs: Certs,
    /// 几个成员都能转发时，各个内网和出口现在用的是谁。
    using: HashMap<String, NodeId>,
    /// 控制器写盘失败之类的错误，隔一阵重试的时刻；0 为没有。
    unsaved: f64,
    /// 等待显示给用户的情况。
    state: String,
    warnings: Vec<String>,
    tests: HashMap<PeerId, (Call, f64)>,
    watch: Option<live::Watch>,
    trial: Option<live::Running>,
    job: Option<gather::Job>,
    dirty: bool,
    quit: bool,
}

pub fn unix() -> u64 {
    unix_ms() / 1000
}

/// 把控制消息写进可靠流。流自己会分出一条条消息，不必再带长度。
pub fn send_framed(core: &mut Core, p: PeerId, data: &[u8]) {
    let mut rest = data;
    while let Some((n, more)) = rest.split_first_chunk::<4>() {
        let n = u32::from_be_bytes(*n) as usize;
        let Some((msg, more)) = more.split_at_checked(n) else { return };
        core.send_message(p, msg);
        rest = more;
    }
}
pub fn framed(msg: &[u8]) -> Vec<u8> {
    [&(msg.len() as u32).to_be_bytes()[..], msg].concat()
}

/// 解析得到的端点，以及其中各地址原来的域名。
type Found = (Vec<Endpoint>, HashMap<SocketAddr, String>);
fn resolve(list: &[Address], ask: impl Fn(&str, u16) -> Vec<SocketAddr>) -> Found {
    let (mut out, mut names) = (vec![], HashMap::new());
    for a in list {
        let mut add = |addr: SocketAddr| out.push(Endpoint { carrier: a.carrier, addr });
        match &a.host {
            Name::Ip(ip) => add(SocketAddr::new(*ip, a.port)),
            Name::Name(n) => {
                for x in ask(n, a.port).into_iter().take(8) {
                    add(x);
                    names.insert(x, n.clone());
                }
            }
        }
    }
    (out, names)
}
pub fn open_main(core: &mut Core, port: u16) -> io::Result<()> {
    let v4 = core.open_udp((Ipv4Addr::UNSPECIFIED, port).into())?;
    // 两个协议族用同一个端口，便于防火墙放行；没有 IPv6 也能工作。
    let port = core.net.local(v4).map_or(0, |a| a.port());
    let v6 = core.open_udp((Ipv6Addr::UNSPECIFIED, port).into()).or_else(|_| core.open_udp((Ipv6Addr::UNSPECIFIED, 0).into()));
    core.main = [Some(v4), v6.ok()];
    Ok(())
}

/// 每条流承载占一个描述符，打洞时要同时开几百个套接字，系统默认的 1024 个不够用。
pub fn raise_files() {
    #[cfg(unix)]
    {
        let mut r = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        // 安全性：两次调用都只读写 r。
        unsafe {
            if libc::getrlimit(libc::RLIMIT_NOFILE, &mut r) == 0 && r.rlim_cur < 65_536 {
                r.rlim_cur = r.rlim_max.min(65_536);
                libc::setrlimit(libc::RLIMIT_NOFILE, &r);
            }
        }
    }
}

/// 服务被强行终止后，清除它留在本机的路由、防火墙规则和 DNS 设置。正常退出时不需要。
#[cfg(target_os = "macos")]
pub fn clean(_: &Path) -> io::Result<()> {
    wwg_tun::clean() // 留下了什么都有记录，不必再建一张网卡
}
#[cfg(not(target_os = "macos"))]
pub fn clean(state: &Path) -> io::Result<()> {
    let prefs = Dir::open(state)?.prefs()?;
    let mode = if prefs.tap { Mode::Tap } else { Mode::Tun };
    let tun = Tun::open(&Config { name: prefs.tun, mode, mtu: crate::chan::MTU as u16, mac: [2, 0, 0, 0, 0, 1] })?;
    // Host 建立时清除同名网卡上次的残留，丢弃时还原。
    Host::new(&tun).map(drop)
}

impl Node {
    pub fn new(o: Options) -> io::Result<Node> {
        let dir = Dir::open(&o.state)?;
        let id = Arc::new(dir.identity()?);
        let mut prefs = dir.prefs()?;
        prefs.tap &= o.app.is_none();
        let bad = |e: String| io::Error::new(io::ErrorKind::InvalidData, e);
        let hub = Hub::load(id.clone(), &dir, listen::FILE)?;
        let saved = dir.text(NET_FILE)?;
        let tuning = Tuning { fec: prefs.fec, max_paths: if prefs.paths > 0 { prefs.paths } else { Tuning::default().max_paths }, ..Default::default() };
        let cipher = Cipher::best();
        // 标记要有管理员权限才能设；只做中继时用不着，手机上另有办法。
        let mark = if o.headless || o.app.is_some() { 0 } else { MARK };
        let protect = o.app.as_ref().and_then(|a| a.protect);
        let client = match saved {
            Some(s) => Some(
                Client::load(
                    id.id(),
                    &s,
                    Local {
                        name: String::new(),
                        platform: String::new(),
                        cipher,
                        offer: Offer::default(),
                        reach: Reach::default(),
                        bridge: vec![],
                        info: Info::default(),
                    },
                )
                .map_err(bad)?,
            ),
            None => None,
        };
        // 监听端的控制器状态没有了，光有成员的那一半没有用处。
        let lost = hub.is_none() && client.as_ref().is_some_and(|c: &Client| c.code().control == id.id());
        let client = client.filter(|_| !lost);
        let network = match (&hub, &client) {
            (Some(h), _) => h.c.map().net(),
            (None, Some(c)) => c.code().net,
            _ => wwg_crypto::NetworkId([0; 16]),
        };
        raise_files();
        let cert = if prefs.tls != 0 { Some(dir.certificate(&[])?) } else { None };
        let mut core = Core::new(id.clone(), network, cipher, NetOpts { mark, protect, cert, ..Default::default() }, tuning)?;
        let memo = Memo::load(&dir, &mut core)?;
        core.relay.quota = prefs.relay_mbps as f64 * 125e3;
        open_main(&mut core, prefs.port)?;
        for (kind, port) in [(Kind::Tcp, prefs.tcp), (Kind::Tls, prefs.tls)] {
            if port != 0 {
                core.listen(kind, (Ipv4Addr::UNSPECIFIED, port).into())?;
                let _ = core.listen(kind, (Ipv6Addr::UNSPECIFIED, port).into());
            }
        }
        let api = Api::open(&o.socket, core.net.waker())?;
        #[cfg(target_os = "macos")]
        if o.socket == crate::api::default_path("wwg") {
            let _ = crate::api::share(&o.socket); // 做不到时仍可以用 sudo
        }
        let dns = match &o.app {
            Some(a) => {
                let s = a.system.clone();
                Dns::new(core.net.waker(), move |_| s.dns())
            }
            None => Dns::new(core.net.waker(), crate::dns::servers),
        };
        let mut n = Node {
            core,
            id,
            dir,
            memo,
            prefs,
            net: None,
            hub,
            opening: vec![],
            host: None,
            app: o.app,
            conf: NetConf::default(),
            trouble: String::new(),
            dns,
            far: Learned::default(),
            headless: o.headless,
            api,
            names: channel(),
            mapper: None,
            mapped: None,
            seen: vec![],
            look: None,
            looks: 0,
            local: vec![],
            from: None,
            moved: Default::default(),
            next_scan: now(),
            client_wake: now(),
            exit_now: None,
            resolvers: vec![],
            filter: None,
            scope: None,
            running: vec![],
            certs: Certs::default(),
            using: HashMap::new(),
            unsaved: 0.0,
            state: "未加入网络".into(),
            warnings: vec![],
            tests: HashMap::new(),
            watch: None,
            trial: None,
            job: None,
            dirty: true, // 设了出口却不在网络里时，也要挡住直连
            quit: false,
        };
        // 没有通知也能工作，只是换网络后发现得晚一些。手机上由应用通知。
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if n.app.is_none() {
            let h = n.handle();
            let _ = wwg_tun::on_change(move || h.network_changed());
        }
        if lost {
            n.warn(format!("{} 不见了，本机不再是监听端：请从备份恢复，或者重新运行 wwg listen", listen::FILE));
        }
        match client {
            _ if n.hub.is_some() => n.resume(client)?,
            Some(c) => n.start(c)?,
            // 上次崩溃时留下的阻断规则已经没有用处，留着的话连加入网络都做不到。
            None if !n.headless && n.app.is_none() && !n.wants_exit() => drop(clean(&o.state)),
            None => {}
        }
        Ok(n)
    }

    pub fn waker(&self) -> wwg_carrier::Waker {
        self.core.net.waker()
    }
    pub fn handle(&self) -> Handle {
        Handle { moved: self.moved.clone(), waker: self.waker() }
    }
    /// 一直运行到 stop 返回真，或者收到停止的命令。
    pub fn run(mut self, stop: impl Fn() -> bool) -> io::Result<()> {
        while !self.quit && !stop() {
            let t = now();
            let mut limit = self.timers(t);
            if let Some(h) = &mut self.hub {
                limit = limit.min(h.timers(t, &mut self.core, &self.dir)?);
            }
            self.core.turn(limit);
            let t = now();
            while let Some(e) = self.core.notes.pop_front() {
                self.on_note(t, e);
            }
            while let Ok((found, hosts)) = self.names.1.try_recv() {
                self.core.hosts = hosts;
                if let Some(j) = &mut self.net
                    && let Some(p) = j.control.peer
                {
                    j.control.found = found.clone();
                    self.core.set_ends(t, p, found);
                }
            }
            while let Some(c) = self.api.next() {
                self.on_call(t, c);
            }
            for (p, pkt) in std::mem::take(&mut self.core.queries) {
                if let Some(x) = self.core.t.get(p) {
                    self.dns.ask(x.id, &pkt, |name| x.guard.may_ask(name));
                }
            }
            for pkt in std::mem::take(&mut self.core.asked) {
                self.dns.ask_book(self.id.id(), &pkt);
            }
            while let Some(a) = self.dns.next() {
                self.on_answer(t, a);
            }
            // 地址和路由往往接连变几次，稍等一下，一起处理。
            if self.moved.load(Relaxed) && self.moved.swap(false, Relaxed) {
                self.next_scan = self.next_scan.min(t + 0.1);
            }
            if self.hub.is_some() {
                self.pump(t)?;
            }
            self.events(t);
            if std::mem::take(&mut self.dirty) {
                self.apply(t);
            }
            self.memo.poll(t, &self.dir, &self.core);
        }
        crate::service::notify("STOPPING=1");
        self.memo.finish(&self.dir, &self.core);
        // 正常退出时告诉各对端，它们不必等超时。
        let all: Vec<PeerId> = self.core.t.iter().map(|x| x.0).collect();
        for p in all {
            self.core.close(p);
        }
        self.core.net.tx.flush();
        Ok(())
    }

    /// 域名解析有了结果。
    fn on_answer(&mut self, t: f64, a: Answer) {
        let own = a.node == self.id.id();
        match &a.far {
            Some(id) => self.learn(t, id, &a.name, &a.data, a.to.port() != 0 || a.done.is_some()),
            None if !own => self.served(t, &a.name, &a.data),
            None => {}
        }
        if a.to.port() == 0 {
            return;
        }
        let Some(pkt) = ip::datagram(a.from, a.to, &a.data) else { return };
        if own {
            self.core.deliver(pkt);
        } else if let Some(p) = self.core.t.find(&a.node) {
            self.core.inject(t, p, &pkt);
        }
    }

    /// 开始使用一个网络（已加入或正在加入）。
    fn start(&mut self, mut client: Client) -> io::Result<()> {
        client.set_local(self.describe());
        let code = client.code().clone();
        let clock = self.core.hs.clock();
        self.core.hs = wwg_crypto::Handshaker::new(self.id.clone(), code.net, self.core.cipher);
        self.core.hs.set_clock(clock);
        let peer = (code.control != self.id.id()).then(|| self.core.t.insert(code.control, "控制器", Cipher::Aes));
        self.state = if client.joined() { "正在连接控制器" } else { "正在联系控制器" }.into();
        self.net = Some(Joined { client, control: Control { peer, up: false, key: 0, found: vec![] } });
        match &mut self.hub {
            Some(h) => h.doors(&mut self.core),
            None => self.keys(),
        }
        self.review();
        self.lookup();
        if let Some(peer) = peer {
            if let Some(p) = self.core.t.get_mut(peer) {
                p.keep = true;
                p.kem = self.memo.control(&code.control);
            }
            self.core.touch(peer);
        }
        if unix() < 1_767_000_000 {
            self.warn("本机时间不对，可能连不上控制器：请先校准时间".into());
        }
        self.dirty = true;
        self.client_wake = now();
        Ok(())
    }
    /// 在别的线程里解析控制器的地址。
    fn lookup(&mut self) {
        let Some(j) = self.net.as_ref().filter(|j| j.control.peer.is_some()) else { return };
        let allowed: Vec<Address> = j.client.code().addrs.iter().filter(|a| self.prefs.allows(a.carrier)).cloned().collect();
        let (tx, waker) = (self.names.0.clone(), self.core.net.waker());
        let system = self.app.as_ref().map(|a| a.system.clone());
        let _ = std::thread::Builder::new().name("resolve".into()).spawn(move || {
            let _ = tx.send(resolve(&allowed, |host, port| match &system {
                Some(s) => s.resolve(host, port),
                None => (host, port).to_socket_addrs().into_iter().flatten().collect(),
            }));
            waker.wake();
        });
    }
    /// 把可用的 NOK 交给核心，并决定用哪一把联系控制器。
    fn keys(&mut self) {
        let Some(j) = &self.net else { return };
        let Some(peer) = j.control.peer else { return };
        let t = unix();
        let noks = j.client.noks(t);
        let all = j.client.control_keys(t);
        let (key, by_code) = all[j.control.key % all.len()].clone();
        let extra = if by_code { vec![key.clone()] } else { vec![] };
        self.core.set_keys(noks, extra);
        if let Some(p) = self.core.t.get_mut(peer) {
            (p.door, p.attach) = (Some(key), by_code);
        }
    }
    /// 本机的情况，报告给控制器。
    fn describe(&self) -> Local {
        let mut at = vec![];
        // 借出去的地址收到的包都交给别人，不能让成员拿它来找本机。
        let mut add = |carrier: Carrier, addr: SocketAddr| {
            if self.prefs.allows(carrier)
                && !self.prefs.lends(addr.ip())
                && at.len() < 16
                && !at.iter().any(|e: &Endpoint| (e.carrier, e.addr) == (carrier, addr))
            {
                at.push(Endpoint { carrier, addr });
            }
        };
        // 反射端口看到的外部地址排在最前面，对方打洞时以它为准。
        if let Some(a) = self.core.nat.public {
            add(Carrier::Udp, a);
        }
        // 同一局域网里的设备都能冒充路由器。它说的公网地址与反射端口看到的不一致时不采用；
        // 路由器外面还有一层 NAT 时说的是内层地址，照旧公布。
        let told = |a: &SocketAddr| !is_public(a.ip()) || self.core.nat.public.is_none_or(|p| !p.is_ipv4() || p.ip() == a.ip());
        if let Some(a) = self.mapper.as_ref().and_then(|m| m.external()).filter(told) {
            add(Carrier::Udp, a);
        }
        let ports: [u16; 2] = std::array::from_fn(|i| self.core.main[i].and_then(|s| self.core.net.local(s)).map_or(0, |a| a.port()));
        for (_, ip, _) in &self.local {
            let port = ports[ip.is_ipv6() as usize];
            if port != 0 {
                add(Carrier::Udp, SocketAddr::new(*ip, port));
            }
        }
        for (_, ip, _) in &self.local {
            for (c, port) in [(Carrier::Tcp, self.prefs.tcp), (Carrier::Tls, self.prefs.tls)] {
                if port != 0 {
                    add(c, SocketAddr::new(*ip, port));
                }
            }
        }
        let nat = match self.core.nat.kind {
            nat::Kind::Open => wwg_control::Nat::Open,
            nat::Kind::Cone => wwg_control::Nat::Cone,
            nat::Kind::Symmetric => wwg_control::Nat::Symmetric,
            nat::Kind::Unknown => wwg_control::Nat::Unknown,
        };
        let carriers = [Carrier::Udp, Carrier::Tcp, Carrier::Tls].into_iter().filter(|c| self.prefs.allows(*c)).collect();
        let name = if self.prefs.name.is_empty() { self.device() } else { self.prefs.name.clone() };
        let mut about = crate::info::collect(&self.local);
        if let Some(a) = &self.app {
            (about.hostname, about.os, about.kernel) = (a.name.clone(), a.os.clone(), a.kernel.clone());
        }
        Local {
            name,
            platform: platform(),
            cipher: self.core.cipher,
            offer: Offer { borrow: self.wanted().map(|(ip, via)| Loan { ip, via }).collect(), ..self.prefs.offer.clone() },
            reach: Reach { at, nat, carriers, step: self.core.nat.step },
            bridge: vec![],
            info: Info {
                labels: self.prefs.labels.clone(),
                running: self.running.clone(),
                no_test: !self.prefs.remote_test,
                jobs: self.prefs.remote_jobs,
                ..about
            },
        }
    }
    /// 设备自己的名称。
    fn device(&self) -> String {
        self.app.as_ref().map_or_else(host_name, |a| a.name.clone())
    }
    fn report(&mut self) {
        let l = self.describe();
        if let Some(j) = &mut self.net {
            j.client.set_local(l);
        }
    }

    // ------------------------------------------------------------ 定时

    fn timers(&mut self, t: f64) -> f64 {
        if t >= self.next_scan {
            self.next_scan = t + rand_range(20.0, 40.0);
            self.scan(t);
        }
        if self.look.is_some_and(|x| t >= x) {
            self.judge();
        }
        if t >= self.client_wake {
            // 没有加入网络时无事可做，start() 会重新设定。
            self.client_wake = self.net.as_mut().map_or(f64::INFINITY, |j| {
                let u = unix();
                t + j.client.poll(u).saturating_sub(u).clamp(1, 3600) as f64
            });
        }
        let mut next = self.next_scan.min(self.client_wake).min(self.look.unwrap_or(f64::INFINITY));
        // 映射来的外部地址变了，路由器线程会叫醒这里。
        let mapped = self.mapper.as_ref().and_then(|m| m.external());
        if mapped != self.mapped {
            self.mapped = mapped;
            self.report();
            self.publish();
        }
        next = next.min(self.answer(t)).min(self.live(t)).min(self.gather(t));
        let mut done = vec![];
        for (p, (call, at)) in &mut self.tests {
            if t >= *at {
                *at = t + 0.5;
                let test = self.core.t.get(*p).and_then(|x| x.chan.as_ref()).and_then(|c| c.test.as_ref());
                match test {
                    Some(x) if call.line(json!({ "phase": x.phase(), "mbps": x.rate })) => {}
                    _ => done.push(*p),
                }
            }
            next = next.min(*at);
        }
        for p in done {
            if let Some((c, _)) = self.tests.remove(&p) {
                c.fail("连接中断了");
            }
        }
        next
    }
    /// 看看本机的地址或默认出口变了没有；变了就重新验证各条路径。
    fn scan(&mut self, t: f64) {
        self.steer();
        let tun = self.core.tun.as_ref().map(|x| x.name().to_string());
        let mut list = addresses();
        list.retain(|x| Some(&x.0) != tun.as_ref());
        // 手机上不一定查得到网卡的名称，按地址排除。
        list.retain(|x| self.app.is_none() || !self.conf.addrs.iter().any(|a| a.addr == x.1) && !self.conf.borrow.contains(&x.1));
        list.sort();
        // 留给文档用的地址，只为查路由。
        let far = [(Ipv4Addr::new(192, 0, 2, 1), 9).into(), (Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1), 9).into()];
        let from = Some(far.map(|a: SocketAddr| self.core.net.source(a)));
        // 装好的路由、防火墙规则和 DNS 设置可能被别的程序清掉。
        let r = if self.app.is_some() { self.apply_app() } else { self.host.as_mut().map_or(Ok(()), Host::refresh) };
        self.report_host(r);
        self.tidy(t);
        if list == self.local && from == self.from {
            return;
        }
        let first = self.from.is_none();
        trace!("本机地址 {list:?}，默认 {from:?}");
        (self.local, self.from) = (list, from);
        self.core.access.local = self.local.iter().map(|x| Prefix::new(x.1, x.2)).collect();
        self.dirty = true; // 防火墙和路由要跟着本机直连的网段变
        self.seen.clear();
        if !first {
            if let Some(m) = &self.mapper {
                m.refresh();
            }
            self.core.network_changed(t);
        }
        self.ask_nat(t);
        self.report();
        self.publish();
    }
    /// 告诉承载，不经隧道时去往各处走哪张网卡。别的系统靠标记，不用逐个指定。
    fn steer(&mut self) {
        #[cfg(target_os = "macos")]
        self.core.net.set_paths(wwg_tun::paths(self.core.tun.as_ref().map_or("", |x| x.name())));
    }
    /// 清理过时的记录。
    fn tidy(&mut self, t: f64) {
        for x in self.core.t.peers.iter_mut().flatten() {
            x.guard.tidy(t);
        }
        self.tell_flows(t);
        self.look_around();
        crate::far::forget(&mut self.core.access.names, t);
        let reach = self.net.as_ref().filter(|_| self.filter.is_some()).map_or(&[][..], |j| &j.client.view().reach);
        let keep = |id: &str| reach.iter().find(|r| r.id == id).map(|r| r.keep);
        if self.far.tidy(t, keep) {
            self.dirty = true;
        }
        self.renew(t, false, |_| true);
        self.retry(t);
    }
    /// 从常用的套接字问两个反射端口，判断 NAT 类型。
    fn ask_nat(&mut self, t: f64) {
        let list = self.core.reflectors.clone();
        for (p, to) in list {
            if let Some(s) = self.core.main[to.is_ipv6() as usize] {
                self.core.reflect(t, p, s, to, None);
                self.look = Some(t + LOOK);
            }
        }
        // 没有反射端口可问，就看控制器从哪里看到本机。
        if self.core.reflectors.is_empty() && self.net.as_ref().is_some_and(|j| j.control.up && j.control.peer.is_some()) {
            (self.look, self.looks) = (Some(t + 0.1), 0);
        }
    }
    fn judge(&mut self) {
        self.look = None;
        if self.core.reflectors.is_empty()
            && let Some(p) = self.net.as_ref().and_then(|j| j.control.peer)
        {
            self.seen = self.core.seen_from(p);
            // 刚连上时还没有测过路径，过一会儿再看。
            if self.seen.is_empty() && self.looks < 6 && self.net.as_ref().is_some_and(|j| j.control.up) {
                self.looks += 1;
                self.look = Some(now() + 0.2 * 1.5f64.powi(self.looks));
            }
        }
        let v4: Vec<Seen> = self.seen.iter().filter(|s| s.via.is_ipv4()).copied().collect();
        if v4.is_empty() {
            return;
        }
        let nat = nat::detect(&v4);
        if nat != self.core.nat {
            self.core.nat = nat;
            self.report();
            self.core.nat_changed(now());
        }
        // 有公网地址就不必麻烦路由器。
        if nat.kind != nat::Kind::Open {
            self.map_port();
        }
    }
    /// 常用的 UDP 端口。
    fn port(&self) -> u16 {
        self.core.main[0].and_then(|s| self.core.net.local(s)).map_or(0, |a| a.port())
    }
    /// 请路由器映射常用的 UDP 端口。
    fn map_port(&mut self) {
        let port = self.port();
        if self.prefs.portmap && self.mapper.is_none() && port != 0 {
            let waker = self.core.net.waker();
            self.mapper = Some(wwg_carrier::portmap::Mapper::start(port, self.core.net.opts().clone(), move || waker.wake()));
        }
    }

    // ------------------------------------------------------------ 通知和事件

    fn on_note(&mut self, t: f64, e: Note) {
        if let Some(h) = &mut self.hub {
            h.on_note(&mut self.core, &self.dir, &e);
        }
        let control = self.net.as_ref().and_then(|j| j.control.peer);
        match e {
            Note::Up { peer, h2, key, kem } if Some(peer) == control => {
                let j = self.net.as_mut().expect("刚检查过");
                self.memo.set_control(j.client.code().control, kem);
                j.control.up = true;
                let by_code = key == j.client.code().key;
                j.client.connected(&h2, by_code, &self.id);
                self.state = if j.client.joined() { "已连接" } else { "等待控制器答复" }.into();
                self.reflectors(t);
            }
            Note::Down { peer } if Some(peer) == control => {
                let j = self.net.as_mut().expect("刚检查过");
                j.control.up = false;
                j.client.disconnected();
                self.state = "与控制器断开，正在重连".into();
                self.watch = None;
                self.stop_test(t, None);
                self.enough(None);
            }
            Note::Message { peer, data } if Some(peer) == control => {
                let j = self.net.as_mut().expect("刚检查过");
                j.client.input(unix(), &framed(&data));
                self.client_wake = t;
            }
            Note::Seek { peer } | Note::Failed { peer } if Some(peer) == control => {
                if matches!(e, Note::Failed { .. }) {
                    // 存下的公钥可能已经坏了，下次重新索取。
                    if let Some(x) = self.core.t.get_mut(peer).filter(|x| x.fails % 4 == 3) {
                        x.kem = None;
                    }
                    if let Some(j) = &mut self.net {
                        j.control.key += 1;
                        if !j.control.up {
                            self.state = "控制器没有回应，正在重试。请检查网络，并核对本机时间：相差一天以上时控制器不会答复".into();
                        }
                    }
                    self.keys();
                }
                self.lookup();
            }
            Note::Doubt => self.next_scan = t,
            Note::Seek { peer } => {
                self.next_scan = t; // 连不上，也可能是本机换了网络
                let id = self.core.t.get(peer).map(|x| x.id);
                if let (Some(id), Some(j)) = (id, &mut self.net) {
                    j.client.connect(id);
                }
            }
            Note::Mapped { sock, via, at } => {
                let port = self.core.net.local(sock).map_or(0, |a| a.port());
                if let Some(ip) = self.core.net.source(via) {
                    self.seen.push(Seen { local: SocketAddr::new(ip, port), via, mapped: at });
                }
                if self.seen.len() >= self.core.reflectors.len() {
                    self.look = Some(t);
                }
            }
            Note::Up { peer, .. } => {
                if let Some(id) = self.core.t.get(peer).map(|x| x.id) {
                    self.renew(t, true, |x| *x == id); // 它可能重启过，不记得替本机解析过什么
                }
            }
            // 有几个可以选时，换一个；断了的回来了，也重新挑。
            Note::Lost { .. } if self.filter.is_some() || self.prefs.exit == "auto" => self.dirty = true,
            Note::Tested { peer, report } => {
                let Some(report) = self.finish_test(peer, report) else { return };
                if let Some((c, _)) = self.tests.remove(&peer) {
                    c.end(json!({ "report": report }));
                }
            }
            _ => {}
        }
    }
    fn events(&mut self, t: f64) {
        if self.unsaved != 0.0 && t >= self.unsaved {
            self.save(t);
        }
        loop {
            let Some(j) = &mut self.net else { return };
            let Some(e) = j.client.event() else { return };
            let control = j.control.peer;
            match e {
                Event::Save => self.save(t),
                Event::Send(data) => match (control, &mut self.hub) {
                    (Some(p), _) => send_framed(&mut self.core, p, &data),
                    (None, Some(h)) => h.input(&mut self.core, &self.dir, &data),
                    _ => {}
                },
                Event::Pending => self.state = "等待管理员批准".into(),
                Event::Denied(why) => {
                    self.state = format!("加入被拒绝：{why}");
                    self.forget();
                }
                Event::Joined => {
                    self.state = "已连接".into();
                    self.dirty = true;
                }
                Event::Removed(why) => {
                    self.state = format!("已被移出网络：{why}");
                    self.forget();
                }
                Event::Nok => {
                    j.control.key = 0;
                    self.keys();
                }
                Event::Later(why) => {
                    self.state = format!("还不能加入：{why}，稍后自动再试");
                    let Some(p) = control else { continue };
                    self.core.close(p);
                    if let Some(x) = self.core.t.get_mut(p) {
                        x.redial = t + rand_range(10.0, 40.0);
                    }
                    self.core.touch(p);
                }
                Event::Net => {
                    if j.control.up && j.client.joined() {
                        self.state = "已连接".into(); // 成员表过期之后又有效了
                    }
                    self.dirty = true;
                    self.reflectors(t);
                }
                Event::Watch { secs, full } => self.on_watch(t, secs, full),
                Event::Test(x) => self.on_test(t, x),
                Event::TestStop(id) => self.stop_test(t, Some(&id)),
                Event::Collect(c) => self.on_collect(t, c),
                Event::More { id, at } => self.on_more(t, &id, at),
                Event::Enough(id) => self.enough(Some(&id)),
                Event::View => {
                    self.review();
                    self.look_around();
                    self.dirty = true;
                }
                Event::Member(id) => {
                    let away = j.client.map().get(&id).is_some_and(|m| !m.online);
                    if let Some(p) = self.core.t.find(&id) {
                        self.core.set_away(p, away);
                    }
                    if let (Some(h), Some(m)) = (&mut self.hub, j.client.map().get(&id).filter(|m| m.id != self.id.id())) {
                        h.came(m);
                    }
                    self.dirty = true;
                }
                Event::Gone(id) => {
                    // 监听端要先把“已被移出”告诉它，由控制器那一半断开。
                    if let Some(p) = self.core.t.find(&id).filter(|p| Some(*p) != control && self.hub.is_none()) {
                        self.core.remove(p);
                    }
                    self.dirty = true;
                }
                Event::Peer(p) => self.on_peer(t, p),
                Event::NoPeer { id, reason } => {
                    if let Some(p) = self.core.t.find(&id) {
                        log(&format!("连不上 {}：{reason}", self.core.t.get(p).map_or("", |x| &x.name)));
                    }
                }
                Event::PublicKey(_) => {}
                Event::Close => {
                    if let Some(p) = control {
                        self.core.close(p);
                    }
                }
                Event::Expired => {
                    self.state = "成员表已过期，正在等待控制器".into();
                    self.dirty = true;
                }
                Event::Warning(w) => self.warn(w),
            }
        }
    }
    fn warn(&mut self, w: String) {
        if self.warnings.contains(&w) {
            return;
        }
        log(&w);
        self.warnings.push(w);
        if self.warnings.len() > 20 {
            self.warnings.remove(0);
        }
    }
    /// 写不进去时隧道照常工作，隔一阵再试。
    fn save(&mut self, t: f64) {
        let Some(j) = &self.net else { return };
        self.unsaved = 0.0;
        if let Err(e) = self.dir.write(NET_FILE, j.client.save().as_bytes()) {
            self.warn(format!("写 {NET_FILE} 失败，会自动重试：{e}"));
            self.unsaved = t + 30.0;
        }
    }
    /// 不再属于这个网络。
    fn forget(&mut self) {
        let all: Vec<PeerId> = self.core.t.iter().map(|x| x.0).collect();
        for p in all {
            self.core.remove(p);
        }
        self.net = None;
        self.review();
        (self.far, self.core.access.names) = Default::default();
        if self.hub.take().is_some() {
            self.core.t.doors = vec![];
            self.dir.remove(listen::FILE);
        }
        self.core.set_keys(vec![], vec![]);
        self.core.set_relays(vec![]);
        self.core.reflectors = vec![];
        self.core.lpm = Default::default();
        self.dir.remove(NET_FILE);
        self.memo.forget_pool();
        self.dirty = true;
    }
    /// 控制器告诉双方彼此的端点，随即互相打洞。
    fn on_peer(&mut self, t: f64, p: wwg_control::Peer) {
        // 刚入网的成员，记录和端点一起送到，成员表还没有应用。先登记，否则对方的握手没有人理，要等好几秒才重试。
        let new = self.net.as_ref().filter(|j| j.client.valid(unix())).and_then(|j| j.client.map().get(&p.id));
        let known = self.core.t.find(&p.id).or_else(|| new.map(|m| self.core.t.admit(m)));
        let Some(x) = known.filter(|_| p.id != self.id.id()) else { return };
        let r = p.reach;
        let ends: Vec<Endpoint> = r.at.into_iter().filter(|e| self.prefs.allows(e.carrier) && r.carriers.contains(&e.carrier)).collect();
        let kind = match r.nat {
            wwg_control::Nat::Open => nat::Kind::Open,
            wwg_control::Nat::Cone => nat::Kind::Cone,
            wwg_control::Nat::Symmetric => nat::Kind::Symmetric,
            wwg_control::Nat::Unknown => nat::Kind::Unknown,
        };
        trace!("控制器给出 {x} 的端点 {ends:?}，NAT {kind:?}");
        let public = ends.iter().find(|e| e.carrier == Carrier::Udp).map(|e| e.addr);
        self.core.set_ends(t, x, ends);
        self.core.set_far(t, x, nat::Nat { kind, step: r.step, public });
        self.core.invited(t, x);
    }
    fn reflectors(&mut self, t: f64) {
        let Some(j) = &self.net else { return };
        let ports = &j.client.net().reflect;
        let Some(p) = j.control.peer else { return };
        let mut list = vec![];
        for v6 in [false, true] {
            if let Some(e) = j.control.found.iter().find(|e| e.carrier == Carrier::Udp && e.addr.is_ipv6() == v6) {
                list.extend(ports.iter().take(2).map(|port| (p, SocketAddr::new(e.addr.ip(), *port))));
            }
        }
        if list != self.core.reflectors {
            self.core.reflectors = list;
        }
        self.seen.clear();
        self.ask_nat(t);
    }

    // ------------------------------------------------------------ 应用成员表

    fn selected(&self, m: &Member, r: &Prefix) -> bool {
        self.prefs.lans.iter().any(|x| x == "*" || names(m, x) || x.parse::<Prefix>().is_ok_and(|p| p.covers(r)))
    }
    /// 选出口：指定的，或者自动选在线的里往返时延最低的。
    fn pick_exit(&self) -> Option<NodeId> {
        if let Some(v) = self.view() {
            return self.managed_exit(v);
        }
        let (want, map) = (&self.prefs.exit, self.net.as_ref()?.client.map());
        if !self.wants_exit() {
            return None;
        }
        let me = self.id.id();
        if want != "auto" {
            // 只借来一个地址也能当出口用：以那个地址出去，不需要对方改写来源。
            let able = |m: &&Member| m.exit.any() || self.borrowed().any(|b| b.1 == m.id);
            return map.members().iter().find(|m| m.id != me && names(m, want) && able(m)).map(|m| m.id);
        }
        let able = map.members().iter().filter(|m| m.exit.any() && m.id != me);
        // 正在用的仍在线就不换，免得正在进行的连接中断。
        let online: Vec<NodeId> = able.filter(|m| self.up(m)).map(|m| m.id).collect();
        if let Some(e) = self.exit_now.filter(|e| online.contains(e)) {
            return Some(e);
        }
        let rtt = |id: &NodeId| self.core.t.find(id).and_then(|p| self.core.t.get(p)?.chan.as_ref()).map_or(1.0, |c| c.link.srtt());
        online.into_iter().min_by(|a, b| rtt(a).total_cmp(&rtt(b))).or(self.exit_now)
    }
    /// 在线，而且本机连得上，至少没有试过连不上。
    fn up(&self, m: &Member) -> bool {
        m.online && !self.core.t.find(&m.id).and_then(|p| self.core.t.get(p)).is_some_and(|x| x.lost)
    }
    /// 某一族的流量能不能从这个出口出去，以哪个借来的地址为来源；没有借地址就由出口换成它自己的。
    /// 要借却还没借到时不通，免得来源悄悄变成出口自己的地址。
    fn way(&self, m: &Member, v4: bool) -> (bool, Option<IpAddr>) {
        let mine = |b: &(IpAddr, NodeId)| b.1 == m.id && b.0.is_ipv4() == v4;
        let from = self.borrowed().find(mine).map(|b| b.0);
        let able = self.serves(m);
        (from.is_some() || (if v4 { able.v4 } else { able.v6 }) && !self.wanted().any(|b| mine(&b)), from)
    }
    /// 自定义路由表：各个出口和归它的网段。
    fn exit_table(&self) -> impl Iterator<Item = Lane<'_>> {
        let list = self.net.as_ref().filter(|j| j.client.valid(unix())).map_or(&[][..], |j| j.client.map().members());
        let me = self.id.id();
        let own = self.prefs.exit_table.iter().map(move |(via, nets)| {
            let m = list.iter().find(|m| names(m, via) && m.id != me);
            Lane { via, nets: nets.into(), m, able: m.map(|m| self.serves(m)).unwrap_or_default() }
        });
        own.chain(self.managed_lanes().filter(move |_| !list.is_empty()))
    }
    /// 本机实际为别人提供什么：成员表批准的，并且本机现在愿意提供；用了控制台时，内网和出口由它安排。
    fn granted(&self, m: &Member) -> Offer {
        if let Some(v) = self.view() {
            let all = self.duties(v);
            let exit = |v4: bool| all.iter().any(|f| f.to.is_default() && f.to.is_ipv4() == v4);
            return Offer {
                routes: all.iter().map(|f| f.to).filter(|p| !p.is_default()).collect(),
                exit: wwg_control::Exit { v4: exit(true), v6: exit(false) },
                ..self.granted_plain(m)
            };
        }
        self.granted_plain(m)
    }
    fn granted_plain(&self, m: &Member) -> Offer {
        let o = &self.prefs.offer;
        Offer {
            routes: m.routes.iter().filter(|r| !r.is_default() && o.routes.iter().any(|x| x.covers(r))).copied().collect(),
            exit: wwg_control::Exit { v4: m.exit.v4 && o.exit.v4, v6: m.exit.v6 && o.exit.v6 },
            relay: m.relay && o.relay,
            lend: m.lend.iter().filter(|p| o.lend.iter().any(|x| x.covers(p))).copied().collect(),
            borrow: vec![],
        }
    }
    /// 设置里要借用的地址，以及向谁借。
    fn wanted(&self) -> impl Iterator<Item = (IpAddr, NodeId)> {
        self.prefs.borrow.iter().filter_map(|(ip, via)| Some((*ip, via.parse().ok().or_else(|| Some(self.member(via).ok()?.id))?)))
    }
    /// 其中已经借到、现在能用的。本机网卡上本来就有的地址不能再配一次，否则原来经那张网卡的流量会改道。
    fn borrowed(&self) -> impl Iterator<Item = (IpAddr, NodeId)> {
        let me = self.net.as_ref().and_then(|j| j.client.map().get(&self.id.id()));
        let held = move |ip, via| me.is_some_and(|m| m.loans.contains(&Loan { ip, via }));
        self.wanted().filter(move |x| held(x.0, x.1) && !self.local.iter().any(|l| l.1 == x.0))
    }
    /// 按成员表和设置更新对端、路由表和本机网络。
    fn apply(&mut self, t: f64) {
        let me = self.id.id();
        let exit = self.pick_exit();
        self.exit_now = exit;
        let moved = self.settle();
        // 网络变了、被移出网络、成员表过期，之前核对过的地址都不再算数。
        let access = &mut self.core.access;
        (access.own, access.nets, access.exit) = (vec![], vec![], [false; 2]);
        (access.lent, access.loans) = (vec![], vec![]);
        (access.dns, self.core.queries) = (false, vec![]);
        let fallback = self.prefs.fallback;
        let mut conf = NetConf { mtu: crate::chan::MTU as u16, mark: MARK, fallback, inward: self.prefs.inward.clone(), ..Default::default() };
        let control = self.net.as_ref().and_then(|j| j.control.peer);
        // 成员表过期后不能再凭它与任何成员通信，重启之后也一样。
        let valid = self.net.as_ref().is_some_and(|j| j.client.valid(unix()));
        let gone: Vec<PeerId> = match &self.net {
            // 监听端的来客和刚移出的成员归控制器那一半管。它们不在路由表里，发来的包都不收。
            _ if self.hub.is_some() => vec![],
            Some(j) if valid => self.core.t.iter().filter(|(p, x)| Some(*p) != control && j.client.map().get(&x.id).is_none()).map(|x| x.0).collect(),
            _ => self.core.t.iter().map(|x| x.0).filter(|p| Some(*p) != control).collect(),
        };
        for p in gone {
            self.core.remove(p);
        }
        let mine = self.net.as_ref().filter(|j| j.client.joined()).and_then(|j| j.client.map().get(&me));
        let offer = mine.map(|m| self.granted(m)).unwrap_or_default();
        conf.borrow = self.borrowed().map(|b| b.0).collect();
        let (mut lent, mut loans) = (vec![], vec![]);
        let mut relays = vec![];
        // 控制台安排的内网：网段，和能转发的成员，先用的在前。
        let mut reach: Vec<(Prefix, Vec<NodeId>)> = vec![];
        for (r, _) in self.reaches().filter(|r| r.1 && valid) {
            if self.prefs.serve && self.view().is_some_and(|v| v.forward.iter().any(|f| f.to == r.to)) {
                continue; // 本机自己就能到
            }
            let via = || self.ranked(&r.id, &r.via).iter().map(|m| m.id).collect();
            match &r.to {
                Target::Net(p) if !p.is_default() => reach.push((*p, via())),
                Target::Domains(_) => reach.extend(self.far.at(&r.id).map(|a| (Prefix::host(a), via()))),
                _ => {}
            }
        }
        if let Some(j) = self.net.as_ref().filter(|_| valid) {
            let map = j.client.map();
            let mut lans: HashSet<Prefix> = reach.iter().map(|r| r.0).collect();
            self.core.t.macs.clear();
            for m in map.members().iter().filter(|m| m.id != me) {
                let used: Vec<Prefix> = match &self.filter {
                    Some(_) => reach.iter().filter(|r| r.1.contains(&m.id)).map(|r| r.0).collect(),
                    None => m.routes.iter().filter(|r| !r.is_default() && self.selected(m, r)).copied().collect(),
                };
                // 本机借给它的地址，发往那里的包都交给它，它也可以用来作来源。
                let ours = m.loans.iter().filter(|l| l.via == me && offer.lend.iter().any(|p| p.contains(l.ip))).map(|l| l.ip);
                let ours: Vec<IpAddr> = ours.collect();
                // 看不见的也要登记：它是中继，或者把本机当中继。
                let seen = self.sees(m);
                let nets = m.addrs().filter(|_| seen).chain(ours.iter().copied()).map(Prefix::host).chain(used).collect();
                let p = self.core.t.admit(m);
                lent.extend(ours.into_iter().map(|a| (a, p)));
                let x = self.core.t.get_mut(p).expect("刚登记");
                x.nets = nets;
                x.macs = std::iter::once(m.mac.0).chain(m.bridge.iter().map(|b| b.1.0)).filter(|_| seen).collect();
                let macs = x.macs.clone();
                self.core.t.macs.extend(macs.into_iter().map(|a| (a, p)));
            }
            let table = &self.core.t;
            let this = &*self;
            loans = this.borrowed().filter_map(|(ip, via)| Some((ip, table.find(&via)?))).collect();
            let mut first: Vec<(Prefix, PeerId)> = lent.iter().map(|&(ip, p)| (Prefix::host(ip), p)).collect();
            // 别人从本机所用的出口借走的地址，直接去找那个人，不绕出口：出口那边把它送回隧道时，来源就对不上了。
            for m in map.members().iter().filter(|m| m.id != me) {
                let theirs = m.loans.iter().filter(|l| Some(l.via) == exit && m.id != l.via);
                first.extend(theirs.filter_map(|l| Some((Prefix::host(l.ip), table.find(&m.id)?))));
            }
            // 自定义路由表。出口用不了的网段既不能直连，也不能改走全局出口。
            for lane in this.exit_table() {
                for net in lane.nets.iter() {
                    match lane.hop(net) {
                        Hop::Via(m) => first.extend(table.find(&m.id).map(|p| (*net, p))),
                        Hop::Blocked(_) if !fallback => first.push((*net, NOWHERE)),
                        _ => {}
                    }
                }
            }
            first.extend(reach.iter().flat_map(|(net, via)| via.iter().filter_map(|id| Some((*net, table.find(id)?)))));
            if let Some((m, p)) = exit.and_then(|e| Some((map.get(&e)?, table.find(&e)?))) {
                let all = [(true, IpAddr::from(Ipv4Addr::UNSPECIFIED)), (false, Ipv6Addr::UNSPECIFIED.into())];
                first.extend(all.into_iter().filter(|x| this.way(m, x.0).0).map(|x| (Prefix::new(x.1, 0), p)));
            }
            self.core.lpm = map.lpm(first, |m, r| {
                if m.id == me || r.is_default() {
                    return None;
                }
                let host = r == Prefix::host(r.addr) && m.addrs().any(|a| a == r.addr);
                let ok = if host { this.sees(m) } else { this.filter.is_none() && this.selected(m, &r) && !offer.routes.contains(&r) };
                if ok && !host {
                    lans.insert(r);
                }
                ok.then(|| table.find(&m.id)).flatten()
            });
            conf.routes.extend(lans);
            relays = j.client.net().relays.iter().map(|r| (r.id, r.at.clone())).filter(|r| r.0 != me).collect();
        } else {
            self.core.lpm = Default::default();
        }
        let mut clash = None;
        if let (Some(j), Some(m)) = (&self.net, mine) {
            let net = j.client.net();
            if let (Some(a), Some(pool)) = (m.ip4, net.pool) {
                if self.headless || self.memo.accepts(pool, &self.core.access.local) {
                    conf.addrs.push(Prefix::host(a.into()));
                    conf.routes.push(pool);
                } else {
                    clash = Some(pool);
                }
            }
            let six = self.view().is_none_or(|v| v.ipv6);
            if six {
                conf.addrs.push(Prefix::host(m.ip6.into()));
                conf.routes.push(wwg_control::net6(&j.client.map().net()));
            }
            let exits = [(offer.exit.v4, IpAddr::from(Ipv4Addr::UNSPECIFIED)), (offer.exit.v6, Ipv6Addr::UNSPECIFIED.into())];
            let exits = exits.into_iter().filter(|x| x.0).map(|x| Prefix::new(x.1, 0));
            conf.forward = match self.view() {
                Some(v) => self.duties(v),
                None => offer.routes.iter().copied().chain(exits).map(|to| Forward { to, masquerade: true }).collect(),
            };
            self.core.access.own = m.addrs().filter(|a| six || a.is_ipv4()).collect();
            self.core.access.nets = offer.routes.clone();
            self.core.access.exit = [offer.exit.v4, offer.exit.v6];
            // 本机就是网络指定的 DNS 服务器时，上面另有服务，由它回答。
            self.core.access.dns = (offer.exit.any() || !lent.is_empty()) && !m.addrs().any(|a| net.dns.contains(&a));
            conf.lend = lent.iter().map(|l| l.0).collect();
            (self.core.access.lent, self.core.access.loans) = (lent, loans);
            if self.core.tap.is_some() {
                let mac = m.mac.0;
                self.core.set_mac(mac);
            }
            if self.prefs.dns {
                (conf.dns, conf.search) = (net.dns.clone(), net.search.clone());
            }
        }
        self.core.set_relay(offer.relay || self.hub.is_some());
        for lane in self.exit_table() {
            for net in lane.nets.iter() {
                match lane.hop(net) {
                    Hop::Direct => conf.direct.push(*net),
                    Hop::Blocked(_) if fallback => {}
                    _ => conf.exits.push(*net),
                }
            }
        }
        // 设了出口就不许绕过它：出口不在线、本机被移出网络时，流量中断而不是泄漏，除非用户允许回落。
        if self.wants_exit() {
            let known = exit.and_then(|e| self.net.as_ref()?.client.map().get(&e)).filter(|_| valid);
            let m = known.filter(|m| m.online);
            if m.is_some() || !fallback {
                let (v4, v6) = m.map_or(Default::default(), |m| (self.way(m, true), self.way(m, false)));
                conf.exit = Some(Exit { v4: v4.0, v6: v6.0, lan: self.prefs.lan, from: [v4.1, v6.1] });
                // 域名也全部交给出口解析，网络下发的服务器和本机原来的都不用：原来的多半在局域网里，查询不会经过出口。
                conf.dns = self.prefs.exit_dns.clone();
                if conf.dns.is_empty() {
                    let v4 = |m: &Member| m.ip4.filter(|_| mine.is_some_and(|x| x.ip4.is_some())).map(IpAddr::from);
                    conf.dns = vec![known.map_or(NO_DNS, |m| v4(m).unwrap_or(m.ip6.into()))];
                }
            }
        }
        // 用了控制台时，域名解析由本程序分派：系统只看到一个虚拟的服务器。
        let global = conf.exit.is_some();
        let mut resolvers = conf.dns.clone();
        let own = conf.addrs.first().map(|a| a.addr);
        let mut book = None;
        if let (Some(v), Some(m), Some(_)) = (self.view(), mine, own) {
            // 用命令行设过的服务器不再起作用，出口的仍然算数。
            let rest = if global { conf.dns.iter().map(|a| (*a, 53).into()).collect() } else { vec![] };
            book = self.book(v, m, rest).filter(|b| b.at.is_some());
            if !global && self.prefs.dns {
                (conf.dns, conf.search) = (vec![], vec![]);
            }
            if let Some(b) = &book {
                (conf.dns, conf.search) = (b.at.into_iter().collect(), self.search(v));
                (conf.split, conf.whole) = (b.domains(), !b.rest.is_empty());
            }
            resolvers = book.as_ref().map_or(conf.dns.clone(), |b| b.rest.iter().map(|a| a.ip()).collect());
        }
        self.resolvers = resolvers;
        self.core.groups = self.prefs.groups.clone();
        self.relays(t, relays);
        if let Some(pool) = clash {
            self.warn(format!("网络的地址池 {pool} 与本机所在的局域网重叠，本机暂时只能用 IPv6 地址访问成员。请让管理员换一个地址池"));
        }
        let scope = self.logged();
        if self.scope.as_deref() != scope.as_ref() {
            self.scope = scope.map(Arc::new);
        }
        for x in self.core.t.peers.iter_mut().flatten() {
            x.guard.reset(self.filter.as_mut().map(|f| f.of(&x.id)));
            x.guard.log(self.scope.as_ref());
        }
        if self.headless {
            return;
        }
        // 先停下不要的：地址从网卡上删掉之后就叫不醒它了。
        self.dns.leave(own.filter(|_| book.is_some()));
        self.core.desk = None;
        let doors = if self.core.access.dns { self.core.access.own.clone() } else { vec![] };
        self.dns.keep(&doors);
        let r = self.apply_host(&conf);
        self.report_host(r);
        if let (Some(own), Some(b)) = (own, book) {
            let at = b.at.expect("刚检查过");
            self.core.desk = Some(Desk { at, own, port: self.dns.desk(me, own, b) });
        }
        // 只借出地址、不当出口时，只替借用的成员解析。
        let access = &self.core.access;
        let guests = if access.exit != [false; 2] { conf.routes } else { self.guests() };
        self.dns.listen(&doors, guests);
        if !moved.is_empty() {
            self.renew(t, true, |id| moved.contains(id));
        }
    }
    /// 借用本机地址的成员的隧道地址。
    fn guests(&self) -> Vec<Prefix> {
        let map = self.net.as_ref().map(|j| j.client.map());
        let ids = self.core.access.lent.iter().filter_map(|l| self.core.t.get(l.1));
        ids.filter_map(|x| map?.get(&x.id)).flat_map(|m| m.addrs().map(Prefix::host)).collect()
    }
    /// 设置本机网络的结果。过一阵会再试，同样的错误只报告一次。
    fn report_host(&mut self, r: io::Result<()>) {
        let new = r.err().map(|e| e.to_string()).unwrap_or_default();
        if !new.is_empty() && new != self.trouble {
            self.warn(format!("设置本机网络时出错：{new}"));
        }
        self.trouble = new;
    }
    /// 换用成员表里的中继。控制器一直连着；其他中继只与排在最前的一个保持连接。
    fn relays(&mut self, t: f64, relays: Vec<(NodeId, Vec<Endpoint>)>) {
        let control = self.net.as_ref().and_then(|j| j.control.peer);
        let list: Vec<(PeerId, Vec<Endpoint>)> = relays.into_iter().filter_map(|(id, at)| Some((self.core.t.find(&id)?, at))).collect();
        let first = list.iter().find(|x| Some(x.0) != control).cloned();
        for (p, x) in self.core.t.peers.iter_mut().enumerate() {
            if let Some(x) = x {
                x.keep = [control, first.as_ref().map(|f| f.0)].contains(&Some(p as PeerId));
            }
        }
        self.core.set_relays(list.into_iter().map(|x| x.0).collect());
        if let Some((p, at)) = first {
            self.core.set_ends(t, p, at);
            self.core.touch(p);
        }
    }
    /// 网卡由应用建立时，把最近的配置交给它。
    fn apply_app(&mut self) -> io::Result<()> {
        let Some(app) = &self.app else { return Ok(()) };
        if self.conf.addrs.is_empty() && self.conf.exit.is_none() {
            self.core.tun = None;
        } else if let Some(tun) = app.system.apply(&self.conf)? {
            self.core.set_tun(tun, false)?;
        }
        Ok(())
    }
    fn apply_host(&mut self, conf: &NetConf) -> io::Result<()> {
        if self.app.is_some() {
            self.conf = conf.clone();
            return self.apply_app();
        }
        if self.core.tun.is_none() {
            if conf.addrs.is_empty() && conf.exit.is_none() {
                return Ok(());
            }
            let mode = if self.prefs.tap { Mode::Tap } else { Mode::Tun };
            let mac = self.net.as_ref().and_then(|j| j.client.me()).map_or([2, 0, 0, 0, 0, 1], |m| m.mac.0);
            let tun = Tun::open(&Config { name: self.prefs.tun.clone(), mode, mtu: crate::chan::MTU as u16, mac })?;
            self.host = Some(Host::new(&tun)?);
            self.core.set_tun(tun, self.prefs.tap)?;
            self.steer(); // 要赶在路由指向隧道之前
            if self.prefs.tap {
                self.core.set_mac(mac);
            }
        }
        match &mut self.host {
            Some(h) => h.apply(conf),
            None => Ok(()),
        }
    }

    // ------------------------------------------------------------ 本地命令

    fn on_call(&mut self, t: f64, c: Call) {
        let r = c.req.clone();
        let text = |k: &str| r[k].as_str().unwrap_or("").to_string();
        match r["cmd"].as_str().unwrap_or("") {
            "status" => c.end(self.status()),
            "debug" => self.debug(t, c),
            "listen" => self.listen(t, c),
            "join" => {
                if self.net.as_ref().is_some_and(|j| j.client.joined()) {
                    return c.fail("已经加入了一个网络，请先运行 wwg leave");
                }
                let mut code: JoinCode = match text("code").parse() {
                    Ok(x) => x,
                    Err(e) => return c.fail(e),
                };
                if code.expired(unix()) {
                    return c.fail("加入码已过期");
                }
                if code.control == self.id.id() {
                    return c.fail("这是本机给出的加入码，请在对方设备上使用");
                }
                if let Err(e) = listen::extra(&mut code, &r["hosts"]) {
                    return c.fail(e);
                }
                let mut new = self.prefs.clone();
                if !text("name").is_empty() {
                    new.name = text("name");
                }
                if let Ok(l) = serde_json::from_value(r["labels"].clone()) {
                    new.labels = l;
                }
                match self.resolve(new) {
                    Ok(p) => self.prefs = p,
                    Err(e) => return c.fail(e),
                }
                let _ = self.dir.save_prefs(&self.prefs);
                self.forget();
                let client = Client::new(self.id.id(), code, self.describe());
                match self.start(client) {
                    Ok(()) => c.end(json!({ "ok": true })),
                    Err(e) => c.fail(e),
                }
            }
            "leave" => {
                self.dissolve(t);
                self.forget();
                // 出口和内网指的是这个网络里的成员，留着只会挡住直连。
                (self.prefs.exit, self.prefs.lans) = (String::new(), vec![]);
                self.prefs.exit_table.retain(|via, _| via == DIRECT);
                self.prefs.borrow.clear();
                if let Err(e) = self.dir.save_prefs(&self.prefs) {
                    self.warn(format!("保存设置失败：{e}"));
                }
                self.state = "未加入网络".into();
                c.end(json!({ "ok": true }));
            }
            "find" => match self.member(&text("node")) {
                Ok(m) => c.end(json!({ "id": m.id.to_string() })),
                Err(e) => c.fail(e),
            },
            "prefs" => c.end(json!({ "prefs": self.prefs })),
            "set" => {
                let mut v = serde_json::to_value(&self.prefs).expect("设置总能写成 JSON");
                if let (Some(v), Some(new)) = (v.as_object_mut(), r["prefs"].as_object()) {
                    v.extend(new.clone());
                }
                let new: Prefs = match serde_json::from_value(v) {
                    Ok(p) => p,
                    Err(e) => return c.fail(format!("设置不对：{e}")),
                };
                let new = match self.resolve(new) {
                    Ok(p) => p,
                    Err(e) => return c.fail(e),
                };
                let restart = (new.port, new.tcp, new.tls, new.tap, &new.tun, new.fec, new.paths)
                    != (self.prefs.port, self.prefs.tcp, self.prefs.tls, self.prefs.tap, &self.prefs.tun, self.prefs.fec, self.prefs.paths);
                if let Err(e) = self.dir.save_prefs(&new) {
                    return c.fail(format!("保存设置失败：{e}"));
                }
                let notes: Vec<String> = if new.offer.lend == self.prefs.offer.lend { vec![] } else { self.lend_notes(&new.offer.lend) };
                self.prefs = new;
                self.core.relay.quota = self.prefs.relay_mbps as f64 * 125e3;
                self.exit_now = None;
                self.report();
                self.look_around();
                self.publish();
                self.dirty = true;
                c.end(json!({ "ok": true, "restart": restart, "notes": notes }));
            }
            "test" => {
                let id = match self.member(&text("node")) {
                    Ok(m) => m.id,
                    Err(e) => return c.fail(e),
                };
                let Some(p) = self.core.t.find(&id) else { return c.fail("现在不能与它通信") };
                let secs = r["secs"].as_u64().unwrap_or(0).min(60) as u16;
                let on = |k: &str| r[k].as_bool().unwrap_or(true) && secs > 0;
                self.core.dial_if_down(t, p);
                let Some(chan) = self.core.t.get_mut(p).and_then(|x| x.chan.as_mut()) else {
                    return c.fail("还没有连上对方，正在连接，请稍后再试");
                };
                if chan.test.as_ref().is_some_and(|x| !x.done) {
                    return c.fail("正在测试这个成员");
                }
                chan.test = Some(Box::new(Test::new(t, chan, secs, r["kbps"].as_u64().unwrap_or(0) as u32, on("up"), on("down"))));
                chan.chores = t;
                self.core.touch(p);
                self.tests.insert(p, (c, t + 0.5));
            }
            "stop" => {
                self.quit = true;
                c.end(json!({ "ok": true }));
            }
            _ => match &mut self.hub {
                Some(h) => match h.command(&mut self.core, &self.dir, c) {
                    Ok(Some(c)) => c.fail("不认识的命令"),
                    Ok(None) => {}
                    Err(e) => h.fail(e),
                },
                None if serde_json::from_value::<wwg_control::Command>(r).is_ok() => {
                    c.fail("本机不是监听端，这条命令要在监听端运行；用控制器的网络请用 wwg ctl")
                }
                None => c.fail("不认识的命令"),
            },
        }
    }
    /// 设置里选的出口和内网改存成完整的 NodeID：名称以后可能归别人，编号的开头可以碰撞。
    fn resolve(&self, mut p: Prefs) -> Result<Prefs, String> {
        let old = &self.prefs;
        let full = |s: &str| self.member(s).map(|m| m.id.to_string());
        if !["", "auto", managed::OFF, &old.exit].contains(&&p.exit[..]) {
            let exits = self.view().map_or(&[][..], |v| &v.exits);
            let known = exits.iter().find(|e| e.global && (e.id == p.exit || e.name == p.exit)).map(|e| e.id.clone());
            p.exit = known.map_or_else(|| full(&p.exit), Ok)?;
        }
        for x in &mut p.lans {
            if x != "*" && x.parse::<Prefix>().is_err() && !old.lans.contains(x) {
                *x = full(x)?;
            }
        }
        p.lans.dedup();
        if p.tap && self.app.is_some() {
            return Err("手机上没有二层虚拟网卡，不能用二层模式".into());
        }
        if !p.certs.is_absolute() {
            return Err("certs 要写完整路径，后台服务的当前目录不是这里".into());
        }
        p.labels.iter_mut().for_each(|l| l.make_ascii_lowercase());
        p.labels.sort();
        p.labels.dedup();
        if let Some(l) = p.labels.iter().find(|l| !wwg_control::label(l)) {
            return Err(format!("“{l}”不能用作域名标签：只写字母、数字、短横线、下划线和点，开头可以是 *."));
        }
        if p.labels.len() > wwg_control::LABELS {
            return Err(format!("域名标签最多 {} 个", wwg_control::LABELS));
        }
        for (via, nets) in std::mem::take(&mut p.exit_table) {
            let via = if via == DIRECT || old.exit_table.contains_key(&via) { via } else { full(&via)? };
            if via == self.id.id().to_string() {
                return Err("出口不能是本机。让这些网段直连请写 direct".into());
            }
            p.exit_table.entry(via).or_default().extend(nets);
        }
        p.exit_table.retain(|_, nets| !nets.is_empty());
        for (ip, via) in &mut p.borrow {
            if old.borrow.get(ip) != Some(via) {
                *via = full(via)?;
            }
            if *via == self.id.id().to_string() {
                return Err(format!("{ip} 不能从本机借"));
            }
            if self.local.iter().any(|l| l.1 == *ip) {
                return Err(format!("{ip} 已经在本机的网卡上了"));
            }
        }
        p.offer.borrow.clear();
        // 借出去之后，发往它的包都归别人，本机的回程流量也不例外。
        // IPv6 有别的地址可用时不要紧，借出期间内核会改挑那一个。
        let other = |a: &IpAddr| a.is_ipv6() && self.local.iter().any(|l| l.1.is_ipv6() && is_public(l.1) == is_public(*a) && !p.lends(l.1));
        let own = self.from.unwrap_or_default().into_iter().flatten().find(|a| p.lends(*a) && !other(a));
        if let Some(a) = own.filter(|_| p.offer.lend != old.offer.lend) {
            return Err(format!("{a} 是本机自己上网用的地址，借出去之后本机就断网了。请换一个额外的地址，或者先让本机的默认路由改用别的地址"));
        }
        p.check()?;
        Ok(p)
    }
    /// 借出这些地址时要提醒的事。
    fn lend_notes(&self, lend: &[Prefix]) -> Vec<String> {
        let mut out = vec![];
        for p in lend {
            let near = self.local.iter().filter(|l| Prefix::new(l.1, l.2).overlaps(p));
            if near.clone().count() == 0 {
                out.push(format!(
                    "{p} 不在本机网卡上，也不在本机直连的网段里，要由机房把它路由到本机才用得了。云服务器的公网 IP 往往对应网卡上的一个内网地址，这种情况请写那个内网地址"
                ));
            }
            // 本机与同一网段的邻居来往时，以这张网卡在该网段的第一个地址为来源。
            for (_, ip, len) in near.filter(|l| l.1.is_ipv4() && p.contains(l.1)) {
                let net = Prefix::new(*ip, *len);
                let other = self.local.iter().any(|l| l.1 != *ip && net.contains(l.1) && !p.contains(l.1));
                let to = match net.addr {
                    IpAddr::V4(a) => IpAddr::from(Ipv4Addr::from(a.to_bits() | 1)),
                    IpAddr::V6(a) => IpAddr::from(Ipv6Addr::from(a.to_bits() | 1)),
                };
                if other && to != *ip && self.core.net.source((to, 9).into()) == Some(*ip) {
                    out.push(format!(
                        "本机访问 {net} 里的邻居时用的来源正是 {ip}，借出后本机与这些邻居之间会不通（经网关上网不受影响）。需要的话，请把它改成网卡上的附加地址"
                    ));
                }
            }
        }
        out
    }
    /// 按名称、地址或 NodeID 的开头找一个成员。名称完全相同的优先；编号的开头至少 8 位，并且只对得上一个。
    fn member(&self, s: &str) -> Result<&Member, String> {
        let j = self.net.as_ref().filter(|j| j.client.joined()).ok_or("还没有加入网络")?;
        let list = j.client.map().members();
        let ip = s.parse::<IpAddr>().ok();
        if let Some(m) = list.iter().find(|m| m.name == s || ip.is_some_and(|a| m.addrs().any(|x| x == a))) {
            return Ok(m);
        }
        let mut hits = list.iter().filter(|m| s.len() >= 8 && m.id.to_string().starts_with(s));
        match (hits.next(), hits.next()) {
            (Some(m), None) => Ok(m),
            (Some(_), Some(_)) => Err(format!("有几个成员的编号都以 {s} 开头，请多写几位")),
            _ => Err(format!("没有这个成员：{s}")),
        }
    }
    /// 出口的使用情况。
    fn egress(&self) -> Value {
        let map = self.net.as_ref().map(|j| j.client.map());
        let global = self.wants_exit().then(|| {
            let m = map.and_then(|x| x.get(&self.exit_now?));
            let (v4, v6) = m.map_or(Default::default(), |m| (self.way(m, true), self.way(m, false)));
            let from: Vec<IpAddr> = [v4.1, v6.1].into_iter().flatten().collect();
            json!({ "name": m.map(|m| &m.name), "online": m.is_some_and(|m| m.online), "v4": v4.0, "v6": v6.0,
                    "from": from,
                    "own_dns": m.is_some_and(|m| self.resolvers.iter().any(|a| m.addrs().any(|x| x == *a))) })
        });
        // 同一个出口负责的网段，按能不能走归到一起。
        let mut table: Vec<(String, &str, Vec<Prefix>)> = vec![];
        for lane in self.exit_table() {
            let via = lane.m.map_or(lane.via, |m| &m.name);
            let from = table.len();
            for net in lane.nets.iter() {
                let why = if let Hop::Blocked(why) = lane.hop(net) { why } else { "" };
                match table[from..].iter_mut().find(|x| x.1 == why) {
                    Some(x) => x.2.push(*net),
                    None => table.push((via.into(), why, vec![*net])),
                }
            }
        }
        let table: Vec<Value> = table.into_iter().map(|(via, why, nets)| json!({ "via": via, "blocked": why, "nets": nets })).collect();
        json!({ "global": global, "table": table, "fallback": self.prefs.fallback, "dns": self.resolvers })
    }
    /// 借来和借出的地址，现在怎样。
    fn loans(&self) -> (Vec<Value>, Vec<Value>) {
        let list = self.net.as_ref().map_or(&[][..], |j| j.client.map().members());
        let borrow = self.prefs.borrow.iter().map(|(ip, via)| {
            let from = list.iter().find(|m| names(m, via));
            let used = self.borrowed().any(|b| b.0 == *ip);
            let why = match from {
                _ if self.local.iter().any(|l| l.1 == *ip) => "本机网卡上已经有这个地址".into(),
                None => "找不到对方".into(),
                Some(m) if used => {
                    if m.online {
                        String::new()
                    } else {
                        "对方离线".into()
                    }
                }
                Some(m) if !m.lend.iter().any(|p| p.contains(*ip)) => "对方没有借出它，或者借出还没有获准".into(),
                Some(m) => match list.iter().find(|x| x.id != self.id.id() && x.loans.contains(&Loan { ip: *ip, via: m.id })) {
                    Some(x) => format!("{} 正在用", x.name),
                    None => "等待管理员批准".into(),
                },
            };
            json!({ "ip": ip, "via": from.map_or(via, |m| &m.name), "active": used, "why": why })
        });
        let me = list.iter().find(|m| m.id == self.id.id());
        let lend = self.prefs.offer.lend.iter().map(|p| {
            let to = list.iter().flat_map(|m| m.loans.iter().map(move |l| (l, m))).filter(|(l, _)| l.via == self.id.id() && p.contains(l.ip));
            let to: Vec<Value> = to.map(|(l, m)| json!({ "ip": l.ip, "to": m.name })).collect();
            json!({ "net": p, "approved": me.is_some_and(|m| m.lend.iter().any(|x| x.covers(p))), "used": to })
        });
        (borrow.collect(), lend.collect())
    }
    fn status(&self) -> Value {
        let Some(j) = &self.net else {
            return json!({ "state": self.state, "joined": false, "id": self.id.id().to_string(), "egress": self.egress(), "warnings": self.warnings });
        };
        let me = self.id.id();
        let map = j.client.map();
        let members: Vec<Value> = map
            .members()
            .iter()
            .filter(|m| m.id != me && self.sees(m))
            .map(|m| {
                let c = self.core.t.find(&m.id).and_then(|p| self.core.t.get(p)?.chan.as_ref());
                let addrs: Vec<String> = m.addrs().map(|a| a.to_string()).collect();
                let used: Vec<String> = m.routes.iter().filter(|r| self.selected(m, r)).map(|r| r.to_string()).collect();
                json!({
                    "name": m.name, "id": m.id.to_string(), "addrs": addrs, "online": m.online, "routes": m.routes, "using": used,
                    "exit": m.exit, "relay": m.relay, "lend": m.lend, "tags": m.tags, "link": c.map(|c| crate::test::snapshot(c)),
                })
            })
            .collect();
        let (borrow, lend) = self.loans();
        let link = j.control.peer.and_then(|p| self.core.t.get(p)).and_then(|x| x.chan.as_ref()).map(|c| crate::test::snapshot(c));
        let nat = format!("{:?}", self.core.nat.kind).to_lowercase();
        let (idle, refused) = self.missing();
        json!({
            "state": self.state, "id": me.to_string(), "network": j.client.net().name, "joined": j.client.joined(),
            "me": j.client.me().map(|m| json!({ "name": m.name, "addrs": m.addrs().map(|a| a.to_string()).collect::<Vec<_>>(), "routes": m.routes, "exit": m.exit, "relay": m.relay })),
            "control": { "up": j.control.up, "link": link, "name": map.get(&j.client.code().control).map(|m| &m.name) },
            "listen": self.hub.as_ref().map(|h| json!({ "port": self.port(), "addrs": h.c.settings().addrs })),
            "nat": nat, "public": self.core.nat.public, "mapped": self.mapper.as_ref().and_then(|m| m.external()),
            "tun": self.core.tun.as_ref().map(|t| t.name()), "exit": self.exit_now.and_then(|e| map.get(&e)).map(|m| m.name.clone()),
            "managed": self.filter.is_some(), "uncertified": self.uncertified(), "logged": self.scope.is_some(), "idle": idle, "refused": refused, "reach": self.reach_status(), "exits": self.exit_status(),
            "egress": self.egress(), "borrow": borrow, "lend": lend, "members": members, "warnings": self.warnings,
        })
    }
}

/// 自定义路由表里由同一个出口负责的网段。
struct Lane<'a> {
    via: &'a str,
    nets: Cow<'a, [Prefix]>,
    m: Option<&'a Member>,
    /// 它能当哪一族的出口。
    able: wwg_control::Exit,
}
/// 一个网段现在怎样走。
enum Hop<'a> {
    Direct,
    Via(&'a Member),
    /// 走不了，以及为什么。
    Blocked(&'static str),
}
impl<'a> Lane<'a> {
    fn hop(&self, net: &Prefix) -> Hop<'a> {
        match self.m {
            _ if self.via == DIRECT => Hop::Direct,
            None => Hop::Blocked("没有这个成员"),
            Some(_) if !self.able.any() => Hop::Blocked("它不是出口"),
            Some(_) if !(if net.is_ipv4() { self.able.v4 } else { self.able.v6 }) => Hop::Blocked("出口不支持这个地址族"),
            Some(m) if !m.online => Hop::Blocked("出口离线"),
            Some(m) => Hop::Via(m),
        }
    }
}

/// 设置里的一项是不是指这个成员：完整的编号，或者直接写在设置文件里的名称。
fn names(m: &Member, s: &str) -> bool {
    m.name == s || m.id.to_string() == s
}
