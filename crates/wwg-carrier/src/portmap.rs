//! 请路由器把一个外部 UDP 端口转到本机，让外面的节点能直接连进来。依次试 PCP（RFC 6887）、NAT-PMP（RFC 6886）、
//! UPnP IGD，只处理 IPv4。
//!
//! 全部工作在一个线程里做，平时睡眠。局域网里谁都可能应答，所以应答一律当作不可信的输入。
use std::io::{self, BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, TcpStream, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel};
use std::time::Duration;

use crate::NetOpts;
use socket2::{Domain, SockRef, Socket, Type};
use wwg_base::{now, rand_range, random, random_below};

/// 请求的租期，秒。程序异常退出后，路由器上的映射最多再留这么久。
const LEASE: u32 = 3600;
/// 失败后重试的最长间隔，秒。
const RETRY_MAX: f64 = 1800.0;
/// 一次 HTTP 应答最多读多少字节。
const HTTP_MAX: u64 = 64 << 10;

/// 一个端口的映射。丢弃时撤销映射并结束线程，最多等 1.5 秒。
pub struct Mapper {
    shared: Arc<Shared>,
    /// 容量为 1：连续多次 refresh 只算一次。先于 done 断开，线程据此结束。
    poke: Option<SyncSender<()>>,
    done: Receiver<()>,
}

#[derive(Default)]
struct Shared {
    /// 外部地址 << 16 | 端口；0 为没有。
    external: AtomicU64,
    stop: AtomicBool,
}

impl Mapper {
    /// 为本机 0.0.0.0 上的 UDP 端口 local_port 申请映射并一直续约。opts 与承载所用的相同，
    /// 使这些包不进隧道。外部地址每次变化后，在工作线程里调用 wake。
    pub fn start(local_port: u16, opts: NetOpts, wake: impl Fn() + Send + 'static) -> Mapper {
        Mapper::spawn(local_port, Env::system(opts), wake)
    }

    fn spawn(local_port: u16, env: Env, wake: impl Fn() + Send + 'static) -> Mapper {
        let ((poke, poked), (end, done)) = (sync_channel(1), sync_channel(0));
        let w = Worker::new(local_port, env, wake);
        let shared = w.shared.clone();
        // 线程开不出来就当作没有映射可用。
        let _ = std::thread::Builder::new().name("portmap".into()).spawn(move || {
            let _end = end; // 线程结束时断开，叫醒 drop
            w.run(poked)
        });
        Mapper { shared, poke: Some(poke), done }
    }

    /// 当前的外部地址，没有映射时为 None。不加锁，可以随时调用。
    pub fn external(&self) -> Option<SocketAddr> {
        let x = self.shared.external.load(Relaxed);
        (x != 0).then(|| SocketAddr::from((Ipv4Addr::from((x >> 16) as u32), x as u16)))
    }

    /// 外部地址仍不是公网地址：路由器外面还有一层 NAT，只有同在那一层里的节点能用这个映射。
    pub fn double_nat(&self) -> bool {
        matches!(self.external(), Some(SocketAddr::V4(a)) if shared_range(*a.ip()))
    }

    /// 网络变化或从休眠中恢复后调用：马上重新核对网关并续约。网络没变时外部端口保持不变。
    pub fn refresh(&self) {
        if let Some(p) = &self.poke {
            let _ = p.try_send(());
        }
    }
}

impl Drop for Mapper {
    fn drop(&mut self) {
        self.shared.stop.store(true, Relaxed);
        self.poke = None;
        let _ = self.done.recv_timeout(Duration::from_millis(1500));
    }
}

/// 本机所在的网络：默认网关（可能取不到）和本机在那张网卡上的地址。
#[derive(Clone, Copy, PartialEq, Debug)]
struct Route {
    gateway: Option<Ipv4Addr>,
    local: Ipv4Addr,
}

/// 与系统有关的部分。测试时换成回环上的假路由器。
struct Env {
    route: Box<dyn Fn() -> Option<Route> + Send>,
    opts: NetOpts,
    /// 网关上 PCP 和 NAT-PMP 的端口。
    pmp_port: u16,
    /// SSDP 的组播地址，以及直接问网关时的端口。
    ssdp: SocketAddrV4,
    ssdp_port: u16,
    /// 第一次重试前的等待，秒。
    retry: f64,
}

impl Env {
    fn system(opts: NetOpts) -> Env {
        let o = opts.clone();
        Env {
            route: Box::new(move || system_route(&o)),
            opts,
            pmp_port: 5351,
            ssdp: SocketAddrV4::new(Ipv4Addr::new(239, 255, 255, 250), 1900),
            ssdp_port: 1900,
            retry: 30.0,
        }
    }
}

/// 在路由器面前的身份。续约和撤销时必须与申请时一致；换了网络就全部重新生成，前后两个网络无从关联。
struct Id {
    nonce: [u8; 12],
    /// 想要的外部地址和端口，得到映射后换成实际分到的，路由器重启后能照原样重建。
    ip: Ipv4Addr,
    port: u16,
    /// UPnP 映射的描述。
    label: String,
}

impl Id {
    fn new() -> Id {
        let mut nonce = [0; 12];
        random(&mut nonce);
        Id { nonce, ip: Ipv4Addr::UNSPECIFIED, port: random_port(), label: word() }
    }
}

fn random_port() -> u16 {
    10_000 + random_below(55_536) as u16
}

/// 像普通单词的随机字符串：固定的描述会让人一眼认出是哪个程序。
fn word() -> String {
    let pick = |s: &[u8]| s[random_below(s.len() as u64) as usize] as char;
    (0..5 + random_below(5)).map(|i| if i % 2 == 0 { pick(b"bcdfghklmnprstvz") } else { pick(b"aeiou") }).collect()
}

/// 只在内部网络使用的地址：私有、运营商级 NAT（100.64/10）、DS-Lite（192.0.0/24）。
fn shared_range(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    ip.is_private() || (a == 100 && b & 0xC0 == 64) || (a, b, c) == (192, 0, 0)
}

/// 能当外部地址的。路由器没有连上外网时，常会给出 0.0.0.0。
fn usable(ip: Ipv4Addr) -> bool {
    !(ip.octets()[0] == 0 || ip.octets()[0] >= 224 || ip.is_loopback() || ip.is_link_local())
}

#[derive(Clone, Debug, PartialEq)]
enum Method {
    Pcp,
    Pmp,
    Upnp(Control),
}

struct Mapping {
    external: SocketAddrV4,
    lease: f64,
    until: f64,
}

/// 路由器给出的映射：外部地址和租期（秒）。
type Grant = (SocketAddrV4, u32);

struct Worker {
    env: Env,
    shared: Arc<Shared>,
    wake: Box<dyn Fn() + Send>,
    local_port: u16,
    route: Option<Route>,
    id: Id,
    mapping: Option<Mapping>,
    /// 最近一次用哪种办法建立了映射。mapping 清空后，路由器上的映射可能还在，仍要靠它来续约和撤销。
    held: Option<Method>,
    /// 正在撤销映射，此时不再理会停止标志。
    closing: bool,
}

impl Worker {
    fn new(local_port: u16, env: Env, wake: impl Fn() + Send + 'static) -> Worker {
        let (shared, wake) = (Arc::default(), Box::new(wake));
        Worker { env, shared, wake, local_port, route: None, id: Id::new(), mapping: None, held: None, closing: false }
    }

    fn run(mut self, poked: Receiver<()>) {
        let mut retry = self.env.retry;
        let mut fresh = true;
        loop {
            let pause = if self.attempt() {
                retry = self.env.retry;
                self.mapping.as_ref().map_or(0.0, |m| m.lease) * rand_range(0.4, 0.6)
            } else {
                if fresh {
                    // 网络多半变了，旧映射不能再当真。定期续约失败则不同，映射到期之前仍然有效。
                    self.mapping = None;
                }
                let p = retry * rand_range(0.5, 1.0);
                retry = (retry * 2.0).min(RETRY_MAX);
                p
            };
            self.publish();
            let next = now() + pause;
            fresh = loop {
                let expiry = self.mapping.as_ref().map_or(f64::INFINITY, |m| m.until);
                let rest = (next.min(expiry) - now()).max(0.0);
                match poked.recv_timeout(Duration::from_secs_f64(rest)) {
                    Ok(()) => {
                        retry = self.env.retry;
                        break true;
                    }
                    Err(RecvTimeoutError::Disconnected) => return self.close(),
                    Err(RecvTimeoutError::Timeout) if now() >= next => break false,
                    Err(RecvTimeoutError::Timeout) => {
                        if now() >= expiry {
                            self.mapping = None;
                            self.publish();
                        }
                    }
                }
            };
        }
    }

    /// 续约或新建映射，成功后结果在 self.mapping 里。失败时保留原来的映射。
    fn attempt(&mut self) -> bool {
        let Some(route) = (self.env.route)() else { return false };
        if self.route != Some(route) {
            (self.route, self.mapping, self.held, self.id) = (Some(route), None, None, Id::new());
            self.publish();
        }
        // 先用上次成功的办法；它不行就轮到其余的，不再重复它。
        let held = self.held.clone();
        let rest = [Method::Pcp, Method::Pmp].into_iter().filter(|m| held.as_ref() != Some(m));
        held.clone().into_iter().chain(rest).any(|by| self.map(by)) || self.discover()
    }

    fn map(&mut self, by: Method) -> bool {
        let got = match &by {
            Method::Pcp => self.pcp(LEASE),
            Method::Pmp => self.pmp(LEASE),
            Method::Upnp(c) => self.upnp(c),
        };
        let Some((external, lease)) = got else { return false };
        let lease = (lease as f64).min(86_400.0);
        // 租期太短的等于没有，按它续约会不停地发包。
        if external.port() == 0 || !usable(*external.ip()) || lease < 2.0 * self.env.retry {
            return false;
        }
        (self.id.ip, self.id.port) = (*external.ip(), external.port());
        self.held = Some(by);
        self.mapping = Some(Mapping { external, lease, until: now() + lease });
        true
    }

    fn publish(&self) {
        let x = self.mapping.as_ref().map_or(0, |m| (m.external.ip().to_bits() as u64) << 16 | m.external.port() as u64);
        if self.shared.external.swap(x, Relaxed) != x {
            (self.wake)();
        }
    }

    fn close(mut self) {
        self.closing = true;
        match self.held.take() {
            Some(Method::Pcp) => _ = self.pcp(0),
            Some(Method::Pmp) => _ = self.pmp(0),
            Some(Method::Upnp(c)) => self.unmap_upnp(&c),
            None => {}
        }
    }

    fn halted(&self) -> bool {
        self.shared.stop.load(Relaxed) && !self.closing
    }

    fn socket(&self, ty: Type, local: Ipv4Addr) -> io::Result<Socket> {
        socket(&self.env.opts, ty, local)
    }

    /// 收一个数据报，最迟等到 end。分段等待，线程该结束时能及时停下。
    fn recv(&self, s: &UdpSocket, buf: &mut [u8], end: f64) -> io::Result<Option<(usize, SocketAddr)>> {
        loop {
            let rest = end - now();
            if rest <= 0.0 || self.halted() {
                return Ok(None);
            }
            s.set_read_timeout(Some(Duration::from_secs_f64(rest.clamp(0.001, 0.05))))?;
            match s.recv_from(buf) {
                Ok(x) => return Ok(Some(x)),
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted) => {}
                Err(e) => return Err(e),
            }
        }
    }

    // ---- PCP 和 NAT-PMP ----

    /// 向网关的 5351 端口发请求并等应答。没有应答时重发两次；端口没有打开时立刻返回。
    fn ask<T>(&self, req: &[u8], read: impl Fn(&[u8]) -> Reply<T>) -> Option<T> {
        let route = self.route?;
        // 连接后，内核只收网关这个端口来的包。
        let s: UdpSocket = self.socket(Type::DGRAM, route.local).ok()?.into();
        s.connect((route.gateway?, self.env.pmp_port)).ok()?;
        let mut buf = [0; 1100]; // PCP 规定的最大长度
        let mut left = 64; // 不相干的应答最多看这么多个
        let waits: &[f64] = if self.closing { &[0.25, 0.25] } else { &[0.25, 0.5, 1.0] };
        for wait in waits {
            if self.halted() {
                return None;
            }
            s.send(req).ok()?;
            let end = now() + wait;
            while let Some((n, _)) = self.recv(&s, &mut buf, end).ok()? {
                match read(&buf[..n]) {
                    Reply::Good(x) => return Some(x),
                    Reply::Refused => return None,
                    Reply::Other => left -= 1,
                }
                if left == 0 {
                    return None;
                }
            }
        }
        None
    }

    /// lease 为 0 时撤销。
    fn pcp(&self, lease: u32) -> Option<Grant> {
        let req = pcp_request(self.route?.local, &self.id, self.local_port, lease);
        self.ask(&req, |b| pcp_reply(b, &req))
    }

    fn pmp(&self, lease: u32) -> Option<Grant> {
        let ip = if lease > 0 { self.ask(&[0, 0], pmp_address)? } else { Ipv4Addr::UNSPECIFIED };
        let req = pmp_request(self.id.port, self.local_port, lease);
        let (port, lease) = self.ask(&req, |b| pmp_mapped(b, self.local_port))?;
        Some((SocketAddrV4::new(ip, port), lease))
    }

    // ---- UPnP ----

    fn discover(&mut self) -> bool {
        let end = now() + 15.0;
        for url in self.search().unwrap_or_default() {
            let Some((200, xml)) = self.http(&url, "GET", "", "") else { continue };
            for c in services(&xml, &url) {
                if now() > end {
                    return false;
                }
                if self.map(Method::Upnp(c)) {
                    return true;
                }
            }
        }
        false
    }

    /// 用 SSDP 找路由器，返回描述文件的地址，默认网关的排在最前。
    fn search(&self) -> Option<Vec<Url>> {
        let route = self.route?;
        let s = self.socket(Type::DGRAM, route.local).ok()?;
        let _ = s.set_multicast_if_v4(&route.local);
        let s: UdpSocket = s.into();
        let mut found = vec![];
        let mut buf = [0; 2048];
        let mut left = 64; // 别的主机的应答最多看这么多个。网关的不限，否则有人抢先发一批就能把它挤掉
        for wait in [1.0, 1.5] {
            if self.halted() {
                return None;
            }
            // 有的路由器不理组播，有的手机不许发组播，所以同时直接问网关。
            for version in [1, 2] {
                let req = format!(
                    "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\n\
                     ST: urn:schemas-upnp-org:device:InternetGatewayDevice:{version}\r\n\r\n"
                );
                let _ = s.send_to(req.as_bytes(), self.env.ssdp);
                if let Some(g) = route.gateway {
                    let _ = s.send_to(req.as_bytes(), (g, self.env.ssdp_port));
                }
            }
            let end = now() + wait;
            loop {
                let (n, from) = match self.recv(&s, &mut buf, end) {
                    Ok(Some((n, SocketAddr::V4(a)))) => (n, *a.ip()),
                    Ok(None) => break,
                    _ => {
                        // Windows 上，对方端口未打开也会使接收报错。停一下，免得一直报错时空转。
                        std::thread::sleep(Duration::from_millis(1));
                        continue;
                    }
                };
                let gateway = Some(from) == route.gateway;
                if !gateway {
                    if left == 0 || !shared_range(from) {
                        continue;
                    }
                    left -= 1;
                }
                let Some(url) = ssdp_location(&buf[..n], from) else { continue };
                if gateway {
                    found.insert(0, url);
                    return Some(found);
                }
                if found.len() < 4 && !found.contains(&url) {
                    found.push(url);
                }
            }
        }
        Some(found)
    }

    /// 一次 HTTP 请求，前后最多 5 秒。
    fn http(&self, url: &Url, method: &str, head: &str, body: &str) -> Option<(u16, String)> {
        if self.halted() {
            return None;
        }
        let s = self.socket(Type::STREAM, self.route?.local).ok()?;
        // 只许到达本网段：存活时间为 1，包过不了任何路由器，应答者无法让我们去连别处的主机。
        s.set_ttl_v4(1).ok()?;
        s.connect_timeout(&url.host.into(), Duration::from_secs(1)).ok()?;
        s.set_write_timeout(Some(Duration::from_secs(1))).ok()?;
        let host = if url.host.port() == 80 { url.host.ip().to_string() } else { url.host.to_string() };
        // 头和内容一次发出：有的路由器只读一次。
        let req = format!("{method} {} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n{head}\r\n{body}", url.path);
        let mut s = TcpStream::from(s);
        s.write_all(req.as_bytes()).ok()?;
        read_http(Timed(s, now() + 3.0))
    }

    /// 调用路由器的一个动作。出错时返回 UPnP 错误码，没有则为 0。
    fn soap(&self, c: &Control, action: &str, args: &[(&str, &str)]) -> Result<String, u32> {
        let service = c.service;
        let args: String = args.iter().map(|(k, v)| format!("<{k}>{v}</{k}>")).collect();
        let body = format!(
            "<?xml version=\"1.0\"?>\r\n<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
             s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body>\
             <u:{action} xmlns:u=\"{service}\">{args}</u:{action}></s:Body></s:Envelope>\r\n"
        );
        let head = format!("Content-Type: text/xml; charset=\"utf-8\"\r\nSOAPAction: \"{service}#{action}\"\r\nContent-Length: {}\r\n", body.len());
        match self.http(&c.url, "POST", &head, &body) {
            Some((200, xml)) => Ok(xml),
            Some((_, xml)) => Err(tag(&xml, "errorCode").and_then(|t| t.0.parse().ok()).unwrap_or(0)),
            None => Err(0),
        }
    }

    fn upnp(&self, c: &Control) -> Option<Grant> {
        let xml = self.soap(c, "GetExternalIPAddress", &[]).ok()?;
        let ip = tag(&xml, "NewExternalIPAddress")?.0.parse().ok().filter(|ip| usable(*ip))?;
        let (local, inner) = (self.route?.local.to_string(), self.local_port.to_string());
        let (mut port, mut lease) = (self.id.port, LEASE);
        // 端口原是分给我们的，路由器却报被占，说明它不许覆盖：先删再建，免得外部端口变来变去。
        let mut ours = self.held.is_some();
        for _ in 0..6 {
            let args = [
                ("NewRemoteHost", ""),
                ("NewExternalPort", &port.to_string()),
                ("NewProtocol", "UDP"),
                ("NewInternalPort", &inner),
                ("NewInternalClient", &local),
                ("NewEnabled", "1"),
                ("NewPortMappingDescription", &self.id.label),
                ("NewLeaseDuration", &lease.to_string()),
            ];
            match self.soap(c, "AddPortMapping", &args) {
                // 不会到期的映射也照样定期重建，路由器重启后才能恢复。
                Ok(_) => return Some((SocketAddrV4::new(ip, port), LEASE)),
                Err(718) if ours => {
                    ours = false;
                    self.unmap_upnp(c);
                }
                Err(718 | 729) => port = random_port(), // 已被占用
                Err(724) => port = self.local_port,     // 只支持内外端口相同
                // 725 是只支持永久映射；不少路由器用另外两个笼统的错误码表示同样的意思。
                Err(725 | 402 | 501) if lease > 0 => lease = 0,
                Err(_) => return None,
            }
        }
        None
    }

    fn unmap_upnp(&self, c: &Control) {
        let port = self.id.port.to_string();
        let _ = self.soap(c, "DeletePortMapping", &[("NewRemoteHost", ""), ("NewExternalPort", &port), ("NewProtocol", "UDP")]);
    }
}

fn socket(o: &NetOpts, ty: Type, local: Ipv4Addr) -> io::Result<Socket> {
    let s = Socket::new(Domain::IPV4, ty, None)?;
    crate::sys::tag(SockRef::from(&s), false, o)?;
    crate::sys::steer(SockRef::from(&s), SocketAddrV4::new(ANYWHERE, 9).into(), o)?; // 只和上网的那张网卡的网关打交道
    s.bind(&SocketAddrV4::new(local, 0).into())?;
    Ok(s)
}

// ---- 报文 ----

enum Reply<T> {
    Good(T),
    Refused,
    /// 不是对这个请求的应答，继续等。
    Other,
}

fn be16(b: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([b[at], b[at + 1]])
}
fn be32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

/// PCP 的 MAP 请求。
fn pcp_request(local: Ipv4Addr, id: &Id, inner: u16, lease: u32) -> [u8; 60] {
    let mut b = [0; 60];
    b[..2].copy_from_slice(&[2, 1]); // 版本 2，操作 MAP
    b[4..8].copy_from_slice(&lease.to_be_bytes());
    b[8..24].copy_from_slice(&local.to_ipv6_mapped().octets());
    b[24..36].copy_from_slice(&id.nonce);
    b[36] = 17; // UDP
    b[40..42].copy_from_slice(&inner.to_be_bytes());
    if lease > 0 {
        b[42..44].copy_from_slice(&id.port.to_be_bytes());
    }
    let ip = if lease > 0 { id.ip } else { Ipv4Addr::UNSPECIFIED };
    b[44..].copy_from_slice(&ip.to_ipv6_mapped().octets());
    b
}

/// 不检查 Epoch：它只用来提示路由器丢了映射，而我们仅有的一个映射，收到应答时已经重建。
fn pcp_reply(b: &[u8], req: &[u8; 60]) -> Reply<Grant> {
    if b.len() < 4 || b[1] & 0x80 == 0 {
        return Reply::Other;
    }
    // 只懂 NAT-PMP 的路由器用版本 0 回答；此时操作码无所谓。
    if b[0] != 2 || b[3] != 0 {
        return Reply::Refused;
    }
    // 随机数、协议、内部端口都要对得上。
    if b.len() < 60 || b[1] != 0x81 || b[24..37] != req[24..37] || b[40..42] != req[40..42] {
        return Reply::Other;
    }
    let ip: [u8; 16] = b[44..60].try_into().unwrap();
    match Ipv6Addr::from(ip).to_ipv4_mapped() {
        Some(ip) => Reply::Good((SocketAddrV4::new(ip, be16(b, 42)), be32(b, 4))),
        None => Reply::Refused,
    }
}

/// NAT-PMP 的映射请求。
fn pmp_request(port: u16, inner: u16, lease: u32) -> [u8; 12] {
    let mut b = [0; 12];
    b[1] = 1; // 映射 UDP
    b[4..6].copy_from_slice(&inner.to_be_bytes());
    if lease > 0 {
        b[6..8].copy_from_slice(&port.to_be_bytes());
    }
    b[8..].copy_from_slice(&lease.to_be_bytes());
    b
}

/// 检查 NAT-PMP 应答的开头。
fn pmp_reply(b: &[u8], op: u8, len: usize) -> Reply<()> {
    if b.len() < 4 || b[1] & 0x80 == 0 {
        return Reply::Other;
    }
    if b[0] != 0 {
        return Reply::Refused; // 只懂 PCP
    }
    if b[1] != 0x80 | op {
        return Reply::Other;
    }
    match be16(b, 2) {
        0 if b.len() >= len => Reply::Good(()),
        0 => Reply::Other,
        _ => Reply::Refused,
    }
}

fn pmp_address(b: &[u8]) -> Reply<Ipv4Addr> {
    match pmp_reply(b, 0, 12) {
        Reply::Good(()) if !usable(be32(b, 8).into()) => Reply::Refused,
        Reply::Good(()) => Reply::Good(be32(b, 8).into()),
        Reply::Refused => Reply::Refused,
        Reply::Other => Reply::Other,
    }
}

/// 外部端口和租期。
fn pmp_mapped(b: &[u8], inner: u16) -> Reply<(u16, u32)> {
    match pmp_reply(b, 1, 16) {
        Reply::Good(()) if be16(b, 8) == inner => Reply::Good((be16(b, 10), be32(b, 12))),
        Reply::Refused => Reply::Refused,
        _ => Reply::Other,
    }
}

/// 只支持 IPv4 数字地址的 http 链接。
#[derive(Clone, Debug, PartialEq)]
struct Url {
    host: SocketAddrV4,
    path: String,
}

impl Url {
    fn parse(s: &str) -> Option<Url> {
        let (scheme, rest) = s.split_at_checked(7)?;
        if !scheme.eq_ignore_ascii_case("http://") {
            return None;
        }
        let (host, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
        let host = host.parse().or_else(|_| host.parse().map(|ip| SocketAddrV4::new(ip, 80))).ok()?;
        Url { host, path: String::new() }.with(if path.is_empty() { "/" } else { path })
    }

    /// 路径会原样写进请求，不许有空格和控制字符。
    fn with(&self, path: &str) -> Option<Url> {
        let good = self.host.port() != 0 && path.len() <= 1024 && path.bytes().all(|c| c.is_ascii_graphic());
        good.then(|| Url { host: self.host, path: path.into() })
    }

    /// 按描述文件里的写法（完整链接、绝对路径或相对路径）得到新地址，不许离开这台主机。
    fn join(&self, s: &str) -> Option<Url> {
        if s.contains("://") {
            return Url::parse(s).filter(|u| u.host.ip() == self.host.ip());
        }
        if s.starts_with('/') {
            return self.with(s);
        }
        let dir = &self.path[..self.path.rfind('/').map_or(0, |i| i + 1)];
        self.with(&format!("{dir}{s}"))
    }
}

/// 从 SSDP 应答里取描述文件的地址，必须指向应答者自己。
fn ssdp_location(b: &[u8], from: Ipv4Addr) -> Option<Url> {
    let text = String::from_utf8_lossy(b);
    let mut lines = text.lines();
    if lines.next()?.split(' ').nth(1) != Some("200") {
        return None;
    }
    let (mut url, mut ours) = (None, false);
    for (k, v) in lines.filter_map(|l| l.split_once(':')) {
        if k.eq_ignore_ascii_case("location") {
            url = Url::parse(v.trim());
        } else if k.eq_ignore_ascii_case("st") {
            ours = v.contains(":InternetGatewayDevice:"); // 电视、打印机之类的不去打扰
        }
    }
    url.filter(|u| ours && *u.host.ip() == from)
}

/// 可以做端口映射的一个服务。
#[derive(Clone, Debug, PartialEq)]
struct Control {
    url: Url,
    service: &'static str,
}

const SERVICES: [&str; 3] =
    ["urn:schemas-upnp-org:service:WANIPConnection:1", "urn:schemas-upnp-org:service:WANIPConnection:2", "urn:schemas-upnp-org:service:WANPPPConnection:1"];

/// 描述文件里能做端口映射的服务，最多 8 个。哪个真的连着外网，要问了外部地址才知道。
fn services(xml: &str, from: &Url) -> Vec<Control> {
    let base = tag(xml, "URLBase").filter(|t| !t.0.is_empty()).and_then(|t| from.join(t.0));
    let base = base.as_ref().unwrap_or(from);
    let mut out = vec![];
    let mut rest = xml;
    while let Some((s, after)) = tag(rest, "service") {
        rest = after;
        let kind = tag(s, "serviceType").and_then(|t| SERVICES.into_iter().find(|k| *k == t.0));
        let url = tag(s, "controlURL").filter(|t| !t.0.is_empty()).and_then(|t| base.join(&t.0.replace("&amp;", "&")));
        if let (Some(service), Some(url)) = (kind, url) {
            out.push(Control { url, service });
        }
        if out.len() == 8 {
            break;
        }
    }
    out
}

/// 第一个名为 name 的元素（不看命名空间前缀）的内容，以及它后面的部分。
/// 只够从路由器的应答里取几个值，不是完整的 XML 解析：不处理同名嵌套和注释。
fn tag<'a>(xml: &'a str, name: &str) -> Option<(&'a str, &'a str)> {
    let mut at = 0;
    let mut open = None;
    loop {
        let start = at + xml[at..].find('<')?;
        let end = start + xml[start..].find('>')?;
        let inside = &xml[start + 1..end];
        at = end + 1;
        let label = inside.strip_prefix('/').unwrap_or(inside);
        let label = label.split(|c: char| c.is_ascii_whitespace() || c == '/').next().unwrap_or("");
        if label.rsplit(':').next() != Some(name) {
            continue;
        }
        match (inside.starts_with('/'), open) {
            (true, Some(from)) => return Some((xml[from..start].trim(), &xml[at..])),
            (false, None) if inside.ends_with('/') => return Some(("", &xml[at..])),
            (false, None) => open = Some(at),
            _ => {}
        }
    }
}

/// 到了时刻就报错的读取。对方一个字节一个字节地拖延，也不能延长总时间。
struct Timed(TcpStream, f64);

impl Read for Timed {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        let rest = self.1 - now();
        if rest < 0.001 {
            return Err(ErrorKind::TimedOut.into());
        }
        self.0.set_read_timeout(Some(Duration::from_secs_f64(rest)))?;
        self.0.read(b)
    }
}

/// 读一个 HTTP 应答，返回状态码和内容。总共最多读 HTTP_MAX 字节，不完整的一律不要。
fn read_http(s: impl Read) -> Option<(u16, String)> {
    let mut r = BufReader::new(s.take(HTTP_MAX));
    fn line(r: &mut impl BufRead) -> Option<String> {
        let mut l = vec![];
        r.read_until(b'\n', &mut l).ok()?;
        l.ends_with(b"\n").then(|| String::from_utf8_lossy(&l).trim().into())
    }
    fn exact(r: &mut impl BufRead, n: u64, out: &mut Vec<u8>) -> Option<()> {
        (r.take(n).read_to_end(out).ok()? as u64 == n).then_some(())
    }
    let status = line(&mut r)?.split(' ').nth(1)?.parse().ok()?;
    let (mut len, mut chunked) = (None, false);
    loop {
        let l = line(&mut r)?;
        if l.is_empty() {
            break;
        }
        let Some((k, v)) = l.split_once(':') else { continue };
        if k.eq_ignore_ascii_case("content-length") {
            len = Some(v.trim().parse().ok()?);
        } else if k.eq_ignore_ascii_case("transfer-encoding") {
            chunked = v.trim().eq_ignore_ascii_case("chunked");
        }
    }
    let mut body = vec![];
    if chunked {
        loop {
            let l = line(&mut r)?;
            let n = u64::from_str_radix(l.split(';').next()?.trim(), 16).ok()?;
            if n == 0 {
                break;
            }
            exact(&mut r, n, &mut body)?;
            line(&mut r)?;
        }
    } else if let Some(n) = len {
        exact(&mut r, n, &mut body)?;
    } else {
        r.read_to_end(&mut body).ok()?;
    }
    Some((status, String::from_utf8_lossy(&body).into_owned()))
}

// ---- 默认网关 ----

/// 本机的网关和地址。本机已有公网地址，或者没有网络时为 None，此时一个包也不发。
fn system_route(o: &NetOpts) -> Option<Route> {
    let gateway = gateway();
    // UDP 的 connect 不发包，只让内核选好出口，从而得知本机地址。取不到网关时，用任意一个公网地址代替。
    let s = socket(o, Type::DGRAM, Ipv4Addr::UNSPECIFIED).ok()?;
    s.connect(&SocketAddrV4::new(gateway.unwrap_or(ANYWHERE), 9).into()).ok()?;
    let local = *s.local_addr().ok()?.as_socket_ipv4()?.ip();
    shared_range(local).then_some(Route { gateway, local })
}

/// 任意一个公网地址，只用来查路由，不向它发包。
const ANYWHERE: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);

#[cfg(target_os = "linux")]
fn gateway() -> Option<Ipv4Addr> {
    parse_proc(&std::fs::read_to_string("/proc/net/route").ok()?)
}

/// 安卓不让应用读 /proc/net/route，默认路由也不在主表里，所以直接问内核：去公网走哪个网关。
#[cfg(any(target_os = "android", all(test, target_os = "linux")))]
fn ask_kernel() -> Option<Ipv4Addr> {
    let s = Socket::new(Domain::from(16), Type::RAW, None).ok()?; // AF_NETLINK，NETLINK_ROUTE
    s.set_read_timeout(Some(Duration::from_secs(1))).ok()?;
    let mut req = [0; 36];
    req[0..4].copy_from_slice(&36u32.to_ne_bytes());
    req[4..6].copy_from_slice(&26u16.to_ne_bytes()); // RTM_GETROUTE
    req[6..8].copy_from_slice(&1u16.to_ne_bytes()); // NLM_F_REQUEST
    req[16..18].copy_from_slice(&[2, 32]); // AF_INET，目的地址 32 位
    req[28..30].copy_from_slice(&8u16.to_ne_bytes());
    req[30..32].copy_from_slice(&1u16.to_ne_bytes()); // RTA_DST
    req[32..36].copy_from_slice(&ANYWHERE.octets());
    s.send(&req).ok()?;
    let mut buf = [0; 4096];
    let n = (&s).read(&mut buf).ok()?;
    parse_netlink(&buf[..n])
}
#[cfg(target_os = "android")]
use ask_kernel as gateway;

#[cfg(target_vendor = "apple")]
fn gateway() -> Option<Ipv4Addr> {
    let mut mib = [libc::CTL_NET, libc::PF_ROUTE, 0, libc::AF_INET, libc::NET_RT_FLAGS, RTF_GATEWAY as i32];
    let mut buf = vec![0u8; 1 << 20]; // 没写到的部分不占物理内存
    let mut n = buf.len();
    // 安全性：mib 有 6 项；buf 可写 n 字节，内核最多写这么多并把实际长度写回 n；不修改设置。
    let e = unsafe { libc::sysctl(mib.as_mut_ptr(), 6, buf.as_mut_ptr().cast(), &mut n, std::ptr::null_mut(), 0) };
    if e == 0 { parse_bsd(buf.get(..n)?) } else { None }
}

#[cfg(windows)]
fn gateway() -> Option<Ipv4Addr> {
    // 只用这一个函数，表里又全是 32 位整数，自己声明比引入绑定库简单。
    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn GetIpForwardTable(table: *mut u32, size: *mut u32, order: i32) -> u32;
    }
    let mut buf = vec![0u32; 256 << 10]; // 没写到的部分不占物理内存
    let mut size = buf.len() as u32 * 4;
    // 安全性：buf 按 4 字节对齐，与 MIB_IPFORWARDTABLE 相同，可写 size 字节；放不下时函数只报错，不写入。
    let e = unsafe { GetIpForwardTable(buf.as_mut_ptr(), &mut size, 0) };
    if e == 0 { parse_windows(&buf) } else { None }
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple", windows)))]
fn gateway() -> Option<Ipv4Addr> {
    None
}

/// /proc/net/route：优先级最高的默认路由。各列为网卡、目的、网关、标志、两个计数、优先级、掩码。
#[cfg(any(target_os = "linux", test))]
fn parse_proc(text: &str) -> Option<Ipv4Addr> {
    let row = |l: &str| {
        let f: Vec<&str> = l.split_ascii_whitespace().collect();
        let hex = |i: usize| u32::from_str_radix(f.get(i)?, 16).ok();
        let default = hex(1)? == 0 && hex(7)? == 0 && hex(3)? & 3 == 3; // 已启用，且有网关
        default.then_some((f.get(6)?.parse::<i64>().ok()?, Ipv4Addr::from(hex(2)?.to_ne_bytes())))
    };
    text.lines().filter_map(row).min_by_key(|r| r.0).map(|r| r.1)
}

/// RTM_NEWROUTE 应答里的 RTA_GATEWAY。
#[cfg(any(target_os = "android", test))]
fn parse_netlink(b: &[u8]) -> Option<Ipv4Addr> {
    let u16_at = |i: usize| Some(u16::from_ne_bytes(b.get(i..i + 2)?.try_into().ok()?));
    if u16_at(4)? != 24 {
        return None;
    }
    let mut at = 28;
    loop {
        let len = u16_at(at)?;
        if u16_at(at + 2)? == 5 {
            return b.get(at + 4..at + 8)?.try_into().ok().map(|a: [u8; 4]| a.into());
        }
        at += (len as usize).max(4).next_multiple_of(4);
    }
}

// rt_msghdr 的长度和标志位。iOS 与 macOS 相同，但 iOS 的头文件和 libc 库里都没有。
#[cfg(any(target_vendor = "apple", test))]
const RT_HEAD: usize = 92;
#[cfg(any(target_vendor = "apple", test))]
const RTF_GATEWAY: u32 = 2;
#[cfg(target_os = "macos")]
const _: () = assert!(size_of::<libc::rt_msghdr>() == RT_HEAD && libc::RTF_GATEWAY as u32 == RTF_GATEWAY);

/// sysctl(NET_RT_FLAGS) 的结果：一串 rt_msghdr，每个后面依次是目的、网关、掩码。
/// 默认路由可能有几条，只对某张网卡有效的（RTF_IFSCOPE）排在后面。
#[cfg(any(target_vendor = "apple", test))]
fn parse_bsd(mut b: &[u8]) -> Option<Ipv4Addr> {
    let mut scoped = None;
    while b.len() >= RT_HEAD {
        let u32_at = |i: usize| u32::from_ne_bytes(b[i..i + 4].try_into().unwrap());
        let (len, flags, addrs) = (u16::from_ne_bytes([b[0], b[1]]) as usize, u32_at(8), u32_at(12));
        let Some(mut m) = b.get(RT_HEAD..len) else { break };
        b = &b[len..];
        // 每个地址的第一个字节是长度，按 4 字节对齐；全零的掩码长度为 0，仍占 4 字节。
        let mut next = |bit: u32| {
            if addrs & bit == 0 || m.is_empty() {
                return &m[..0];
            }
            let n = m[0] as usize;
            let (a, rest) = m.split_at(n.max(1).next_multiple_of(4).min(m.len()));
            m = rest;
            &a[..n.min(a.len())]
        };
        let (dst, via, mask) = (next(1), next(2), next(4));
        let zero = |a: &[u8]| a.iter().skip(4).all(|x| *x == 0);
        if flags & RTF_GATEWAY == 0 || !zero(dst) || !zero(mask) || via.len() < 8 || via[1] != 2 {
            continue; // 不是默认路由，或者网关不是 IPv4 地址
        }
        let ip = Ipv4Addr::new(via[4], via[5], via[6], via[7]);
        if flags & 0x100_0000 == 0 {
            return Some(ip);
        }
        scoped = scoped.or(Some(ip));
    }
    scoped
}

/// MIB_IPFORWARDTABLE：条数，之后每条 14 个整数，依次为目的、掩码、策略、下一跳、网卡、类型……第 9 个是优先级。
#[cfg(any(windows, test))]
fn parse_windows(t: &[u32]) -> Option<Ipv4Addr> {
    let (n, rows) = t.split_first()?;
    let default = |r: &&[u32; 14]| r[0] == 0 && r[1] == 0 && r[3] != 0 && r[5] != 3; // 类型 3 是直连
    rows.as_chunks().0.iter().take(*n as usize).filter(default).min_by_key(|r| r[9]).map(|r| r[3].to_ne_bytes().into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::net::TcpListener;
    use std::sync::Mutex;
    use std::sync::mpsc::channel;
    use wwg_base::Rng;

    const LO: Ipv4Addr = Ipv4Addr::LOCALHOST;
    const WAN: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);
    const INNER: u16 = 4321;
    /// 回环上没有程序监听的端口，向它发包会立刻收到拒绝。
    const SHUT: u16 = 1;

    fn env(pmp_port: u16, ssdp: u16) -> Env {
        Env {
            route: Box::new(|| Some(Route { gateway: Some(LO), local: LO })),
            opts: NetOpts::default(),
            pmp_port,
            ssdp: SocketAddrV4::new(LO, ssdp),
            ssdp_port: ssdp,
            retry: 0.1,
        }
    }
    fn start(env: Env) -> (Mapper, Receiver<()>) {
        let (tx, rx) = channel();
        (Mapper::spawn(INNER, env, move || _ = tx.send(())), rx)
    }
    /// 等到条件成立，返回用时。
    fn until(secs: f64, what: &str, mut f: impl FnMut() -> bool) -> f64 {
        let t = now();
        while !f() {
            assert!(now() - t < secs, "等不到：{what}");
            std::thread::sleep(Duration::from_millis(5));
        }
        now() - t
    }
    fn port_of(m: &Mapper) -> u16 {
        m.external().unwrap().port()
    }

    /// 假的 UDP 服务端：每个请求交给 f，返回的各个数据报依次发回；请求同时交给测试核对。
    fn udp_at(ip: Ipv4Addr, port: u16, mut f: impl FnMut(&[u8]) -> Vec<Vec<u8>> + Send + 'static) -> (u16, Receiver<Vec<u8>>) {
        let s = UdpSocket::bind((ip, port)).unwrap();
        let port = s.local_addr().unwrap().port();
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let mut b = [0; 2048];
            loop {
                let (n, a) = match s.recv_from(&mut b) {
                    Ok(x) => x,
                    // 上一个应答发到了已经关闭的端口，Windows 在这里报告；不影响接着收。
                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
                    Err(_) => return,
                };
                let _ = tx.send(b[..n].to_vec());
                f(&b[..n]).iter().for_each(|r| _ = s.send_to(r, a));
            }
        });
        (port, rx)
    }
    fn udp(f: impl FnMut(&[u8]) -> Vec<Vec<u8>> + Send + 'static) -> (u16, Receiver<Vec<u8>>) {
        udp_at(LO, 0, f)
    }

    fn pcp_answer(req: &[u8], result: u8, ip: Ipv4Addr, lease: u32) -> Vec<u8> {
        let mut b = req.to_vec();
        b[1] |= 0x80;
        b[3] = result;
        b[4..8].copy_from_slice(&lease.min(be32(req, 4)).to_be_bytes());
        b[8..24].fill(0);
        b[44..60].copy_from_slice(&ip.to_ipv6_mapped().octets());
        b
    }
    /// 只懂 NAT-PMP 的路由器。
    fn pmp_answer(req: &[u8], ip: Ipv4Addr, port: u16, lease: u32) -> Vec<u8> {
        let mut b = vec![0, 0x80 | req[1], 0, 0, 0, 0, 0, 9];
        match req {
            [0, 0] => b.extend(ip.octets()),
            [0, 1, ..] => {
                b.extend(&req[4..6]);
                b.extend(port.to_be_bytes());
                b.extend(lease.min(be32(req, 8)).to_be_bytes());
            }
            _ => b[3] = 1, // 版本不支持
        }
        b
    }

    #[test]
    fn pcp_maps_renews_and_revokes() {
        let (port, seen) = udp(|r| {
            // 先来几个不相干的：随机数不对、端口不对、太短、不是应答。
            let good = pcp_answer(r, 0, WAN, 1);
            let mut a = pcp_answer(r, 0, Ipv4Addr::new(8, 8, 8, 8), 1);
            let mut b = a.clone();
            (a[30], b[41]) = (a[30] ^ 1, b[41] ^ 1);
            vec![a, b, good[..59].to_vec(), r.to_vec(), vec![], good]
        });
        let (m, woken) = start(env(port, SHUT));
        until(1.0, "映射", || m.external().is_some());
        let ext = port_of(&m);
        assert_eq!(m.external().unwrap(), SocketAddr::from((WAN, ext)));
        assert!(ext >= 10_000 && !m.double_nat());
        woken.recv_timeout(Duration::from_secs(1)).unwrap();

        let first = seen.recv().unwrap();
        assert_eq!((first.len(), &first[..4], be32(&first, 4)), (60, &[2, 1, 0, 0][..], LEASE));
        assert_eq!(first[8..24], LO.to_ipv6_mapped().octets());
        assert_eq!((first[36], be16(&first, 40), be16(&first, 42)), (17, INNER, ext));
        assert_eq!(first[44..60], Ipv4Addr::UNSPECIFIED.to_ipv6_mapped().octets());
        // 租期只有 1 秒，约 0.5 秒续一次。除了带上分到的外部地址，内容与第一次完全相同；外部地址不变，所以不再通知。
        let renewal = [&first[..44], &WAN.to_ipv6_mapped().octets()].concat();
        let t = now();
        for _ in 0..3 {
            assert_eq!(seen.recv_timeout(Duration::from_secs(1)).unwrap(), renewal);
        }
        assert!((1.1..2.0).contains(&(now() - t)), "续约间隔不对：{}", now() - t);
        assert_eq!(port_of(&m), ext);
        assert!(woken.try_recv().is_err());

        let t = now();
        drop(m);
        assert!(now() - t < 0.2);
        let last = seen.try_iter().last().expect("没有撤销");
        assert_eq!((be32(&last, 4), &last[24..42], &last[42..44]), (0, &first[24..42], &[0, 0][..]));
        assert_eq!(last[44..60], first[44..60], "撤销时外部地址也必须是零");
    }

    #[test]
    fn falls_back_to_nat_pmp() {
        // 路由器自己另选了外部端口，续约时应当沿用它。
        let (port, seen) = udp(|r| vec![pmp_answer(r, WAN, 7777, 1)]);
        let (m, _woken) = start(env(port, SHUT));
        assert!(until(1.0, "映射", || m.external().is_some()) < 0.2, "版本不支持时应当立刻换协议");
        assert_eq!(m.external().unwrap(), SocketAddr::from((WAN, 7777)));
        assert_eq!(seen.recv().unwrap()[0], 2);
        let inner = INNER.to_be_bytes();
        for renewed in [false, true] {
            assert_eq!(seen.recv().unwrap(), [0, 0]);
            let r = seen.recv().unwrap();
            assert_eq!((r.len(), &r[..4], &r[4..6], be32(&r, 8)), (12, &[0, 1, 0, 0][..], &inner[..], LEASE));
            assert_eq!(be16(&r, 6) == 7777, renewed);
        }
        drop(m);
        assert_eq!(seen.try_iter().last().unwrap(), [0, 1, 0, 0, inner[0], inner[1], 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn old_router_on_a_lossy_link() {
        // 不认识的版本不予理会，认识的请求也要发两遍才答。
        let mut last = vec![];
        let (port, _seen) = udp(move |r| {
            let again = std::mem::replace(&mut last, r.to_vec()) == r;
            if again && r[0] == 0 { vec![pmp_answer(r, WAN, 7777, 100)] } else { vec![] }
        });
        let (m, _woken) = start(env(port, SHUT));
        let t = until(4.0, "映射", || m.external().is_some());
        assert!((2.2..3.0).contains(&t), "先等 PCP 1.75 秒，再各等 0.25 秒两次：{t}");
    }

    /// 假的 UPnP 路由器：真的维护映射表，fail 可以让某次 AddPortMapping 报错。
    struct Igd {
        ssdp: u16,
        table: Arc<Mutex<BTreeMap<u16, String>>>,
        log: Arc<Mutex<Vec<String>>>,
    }
    const DESC: &str = r#"<?xml version="1.0"?><root xmlns="urn:schemas-upnp-org:device-1-0"><device>
        <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType><serviceList><service>
        <serviceType>urn:schemas-upnp-org:service:Layer3Forwarding:1</serviceType><controlURL>/L3F</controlURL></service></serviceList>
        <deviceList><device><serviceList>
        <service><serviceType>urn:schemas-upnp-org:service:WANPPPConnection:1</serviceType><controlURL>/ppp</controlURL></service>
        <service><SCPDURL/><serviceType> urn:schemas-upnp-org:service:WANIPConnection:1
        </serviceType><controlURL>ctl/IP?a=1&amp;b=2</controlURL></service></serviceList></device></deviceList></device></root>"#;

    fn read_request(s: &TcpStream) -> String {
        let mut r = BufReader::new(s);
        let (mut all, mut n) = (String::new(), 0);
        loop {
            let at = all.len();
            if r.read_line(&mut all).unwrap_or(0) <= 2 {
                break;
            }
            if let Some(x) = all[at..].strip_prefix("Content-Length: ") {
                n = x.trim().parse().unwrap();
            }
        }
        let mut b = vec![0; n];
        let _ = r.read_exact(&mut b);
        all + std::str::from_utf8(&b).unwrap()
    }
    fn arg(req: &str, name: &str) -> String {
        tag(req, name).unwrap_or_else(|| panic!("缺少 {name}")).0.into()
    }

    fn igd(ip: Ipv4Addr, mut fail: impl FnMut(&BTreeMap<u16, String>, &str) -> Option<u32> + Send + 'static) -> Igd {
        let http = TcpListener::bind((LO, 0)).unwrap();
        let at = http.local_addr().unwrap();
        let (ssdp, _) = udp(move |r| {
            let r = str::from_utf8(r).unwrap();
            assert!(r.starts_with("M-SEARCH * HTTP/1.1\r\n") && r.ends_with("\r\n\r\n") && r.contains("MAN: \"ssdp:discover\"\r\n"));
            let st = r.lines().find_map(|l| l.strip_prefix("ST: ")).unwrap();
            vec![format!("HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nst:{st}\r\nLocation: http://{at}/d/root.xml\r\n\r\n").into()]
        });
        let (table, log) = (Arc::new(Mutex::new(BTreeMap::new())), Arc::new(Mutex::new(vec![])));
        let (t, l) = (table.clone(), log.clone());
        std::thread::spawn(move || {
            let mut idle = vec![];
            for s in http.incoming() {
                let mut s = s.unwrap();
                let req = read_request(&s);
                l.lock().unwrap().push(req.clone());
                let mut t = t.lock().unwrap();
                let (code, inner) = if req.starts_with("GET /d/root.xml ") {
                    // 描述文件用分块编码，每块的大小故意不同。
                    let mut out = String::from("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n");
                    for c in DESC.as_bytes().chunks(300) {
                        out += &format!("{:X};x=y\r\n{}\r\n", c.len(), str::from_utf8(c).unwrap());
                    }
                    let _ = s.write_all((out + "0\r\n\r\n").as_bytes());
                    continue;
                } else if req.starts_with("POST /ppp ") {
                    (200, "<NewExternalIPAddress></NewExternalIPAddress>".into()) // 这个接口没有连上外网
                } else if !req.starts_with("POST /d/ctl/IP?a=1&b=2 ") {
                    (404, String::new())
                } else if req.contains("#GetExternalIPAddress\"") {
                    (200, format!("<NewExternalIPAddress>{ip}</NewExternalIPAddress>"))
                } else if req.contains("#DeletePortMapping\"") {
                    assert_eq!((arg(&req, "NewProtocol"), arg(&req, "NewRemoteHost")), ("UDP".into(), "".into()));
                    match t.remove(&arg(&req, "NewExternalPort").parse().unwrap()) {
                        Some(_) => (200, String::new()),
                        None => (500, "<errorCode>714</errorCode>".into()),
                    }
                } else if req.contains("#AddPortMapping\"") {
                    assert_eq!((arg(&req, "NewInternalClient"), arg(&req, "NewInternalPort")), (LO.to_string(), INNER.to_string()));
                    match fail(&t, &req) {
                        Some(e) => (500, format!("<UPnPError><errorCode>{e}</errorCode></UPnPError>")),
                        None => {
                            t.insert(arg(&req, "NewExternalPort").parse().unwrap(), arg(&req, "NewLeaseDuration"));
                            (200, String::new())
                        }
                    }
                } else {
                    (500, "<errorCode>401</errorCode>".into())
                };
                let body = format!("<s:Envelope><s:Body>{inner}</s:Body></s:Envelope>");
                let _ = write!(s, "HTTP/1.1 {code} X\r\nServer: x\r\nCONTENT-LENGTH: {}\r\n\r\n{body}", body.len());
                idle.push(s); // 有的路由器不理会 Connection: close，要靠长度判断结束
            }
        });
        Igd { ssdp, table, log }
    }

    #[test]
    fn falls_back_to_upnp() {
        // PCP 和 NAT-PMP 都明确拒绝。UPnP 先报端口被占，再报只支持永久映射。
        let (pmp, _seen) = udp(|r| vec![if r[0] == 2 { pcp_answer(r, 2, WAN, 60) } else { vec![0, 0x80 | r[1], 0, 2] }]);
        let mut n = 0;
        let r = igd(WAN, move |_, _| {
            n += 1;
            [Some(718), Some(725)].get(n - 1).copied().flatten()
        });
        let (m, woken) = start(env(pmp, r.ssdp));
        until(3.0, "映射", || m.external().is_some());
        let ext = port_of(&m);
        assert_eq!(m.external().unwrap().ip(), WAN);
        assert_eq!(*r.table.lock().unwrap(), [(ext, "0".to_string())].into());
        woken.recv().unwrap();

        // 网络没有变化时，刷新只是就地续约：不重新搜索，端口、描述都不变。
        let old = std::mem::take(&mut *r.log.lock().unwrap());
        m.refresh();
        until(1.0, "续约", || r.log.lock().unwrap().len() >= 2);
        let new = r.log.lock().unwrap().clone();
        assert!(new[0].starts_with("POST ") && new[0].contains("#GetExternalIPAddress\""));
        let adds: Vec<&String> = old.iter().chain(&new).filter(|r| r.contains("#AddPortMapping")).collect();
        assert_eq!(adds.len(), 4);
        let field = |i: usize, k: &str| arg(adds[i], k);
        assert_ne!(field(0, "NewExternalPort"), field(1, "NewExternalPort"));
        assert_eq!((field(1, "NewLeaseDuration"), field(2, "NewLeaseDuration")), ("3600".into(), "0".into()));
        assert_eq!(field(3, "NewExternalPort"), ext.to_string());
        let label = field(0, "NewPortMappingDescription");
        assert!((5..10).contains(&label.len()) && label.bytes().all(|c| c.is_ascii_lowercase()));
        assert_eq!(field(3, "NewPortMappingDescription"), label);
        assert!(woken.try_recv().is_err());

        drop(m);
        assert!(r.table.lock().unwrap().is_empty(), "没有撤销");
    }

    #[test]
    fn router_that_refuses_to_overwrite() {
        let r = igd(Ipv4Addr::new(100, 72, 1, 2), |t, req| t.contains_key(&arg(req, "NewExternalPort").parse().unwrap()).then_some(718));
        let (m, _woken) = start(env(SHUT, r.ssdp));
        until(3.0, "映射", || m.external().is_some());
        assert!(m.double_nat(), "100.64/10 应标记为双层 NAT");
        let ext = port_of(&m);
        let count = || r.log.lock().unwrap().iter().filter(|r| r.contains("#AddPortMapping")).count();
        assert_eq!(count(), 1);
        m.refresh();
        until(1.0, "续约", || count() == 3);
        until(1.0, "重建", || r.table.lock().unwrap().contains_key(&ext));
        assert_eq!((port_of(&m), r.table.lock().unwrap().len()), (ext, 1));
    }

    #[test]
    fn same_port_only() {
        let r = igd(WAN, |_, req| (arg(req, "NewExternalPort") != arg(req, "NewInternalPort")).then_some(724));
        let (m, _woken) = start(env(SHUT, r.ssdp));
        until(3.0, "映射", || m.external().is_some());
        assert_eq!(port_of(&m), INNER);
    }

    #[test]
    fn never_visits_other_hosts() {
        // 应答者让我们去另一台主机，或者应答者既不是网关也不在内网。
        let other = Ipv4Addr::new(127, 0, 0, 2);
        let trap = TcpListener::bind((other, 0)).unwrap();
        trap.set_nonblocking(true).unwrap();
        let at = trap.local_addr().unwrap();
        let answer = move |r: &[u8]| {
            assert!(r.starts_with(b"M-SEARCH"));
            vec![format!("HTTP/1.1 200 OK\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nLOCATION: http://{at}/\r\n\r\n").into()]
        };
        let ((a, seen_a), (b, seen_b)) = (udp(answer), udp_at(other, 0, answer));
        let mut e = env(SHUT, a);
        e.ssdp = SocketAddrV4::new(other, b);
        let (m, _woken) = start(e);
        // 每轮向两处各问两个版本；第二次搜索开始，说明第一次已经彻底结束。
        for _ in 0..5 {
            seen_a.recv_timeout(Duration::from_secs(5)).unwrap();
            seen_b.recv_timeout(Duration::from_secs(5)).unwrap();
        }
        assert_eq!(trap.accept().unwrap_err().kind(), ErrorKind::WouldBlock, "访问了别的主机");
        assert!(m.external().is_none());
    }

    #[test]
    fn a_noisy_host_cannot_drown_the_router() {
        // 别的主机抢先发来大量应答；网关 0.1 秒后才答，前面也夹着一批不相干的。
        let junk = || vec![b"HTTP/1.1 200 OK\r\n\r\n".to_vec(); 70];
        let r = igd(WAN, |_, _| None);
        let relay = UdpSocket::bind((LO, 0)).unwrap();
        let (slow, _seen) = udp(move |q| {
            std::thread::sleep(Duration::from_millis(100));
            relay.send_to(q, (LO, r.ssdp)).unwrap();
            let mut b = vec![0; 2048];
            let n = relay.recv(&mut b).unwrap();
            [junk(), vec![b[..n].to_vec()]].concat()
        });
        let other = Ipv4Addr::new(127, 0, 0, 2);
        let (noisy, _seen) = udp_at(other, 0, move |_| junk());
        let mut e = env(SHUT, slow);
        e.ssdp = SocketAddrV4::new(other, noisy);
        let mut w = Worker::new(INNER, e, || ());
        w.route = (w.env.route)();
        assert_eq!(w.search().unwrap().len(), 1);
    }

    #[test]
    fn silent_router_is_left_alone() {
        let ((port, seen), (ssdp, asked)) = (udp(|_| vec![]), udp(|_| vec![]));
        let mut e = env(port, ssdp);
        e.retry = 30.0;
        let t = now();
        let (m, woken) = start(e);
        // 第二轮搜索的最后一个包之后 1.5 秒，这次尝试结束。
        for _ in 0..8 {
            asked.recv_timeout(Duration::from_secs(8)).unwrap();
        }
        assert!(now() - t < 6.0);
        std::thread::sleep(Duration::from_millis(2500));
        let all: Vec<_> = seen.try_iter().collect();
        assert_eq!(all.iter().map(|r| r[0]).collect::<Vec<_>>(), [2, 2, 2, 0, 0, 0]);
        assert!(asked.try_recv().is_err() && woken.try_recv().is_err() && m.external().is_none());
        // 网络变化后不等 30 秒，立刻再试；这时丢弃，不必等它试完。
        m.refresh();
        seen.recv_timeout(Duration::from_millis(500)).unwrap();
        let t = now();
        drop(m);
        assert!(now() - t < 0.3, "结束太慢：{}", now() - t);
        std::thread::sleep(Duration::from_millis(300));
        assert!(seen.try_iter().count() <= 1);
    }

    #[test]
    fn hung_router_does_not_hold_up_drop() {
        // 连得上，但从不应答。
        let http = TcpListener::bind((LO, 0)).unwrap();
        let at = http.local_addr().unwrap();
        let (ssdp, _seen) =
            udp(move |_| vec![format!("HTTP/1.1 200 OK\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nLOCATION: http://{at}/\r\n\r\n").into()]);
        let alive = Arc::new(());
        let held = alive.clone();
        let m = Mapper::spawn(INNER, env(SHUT, ssdp), move || _ = &held);
        let _conn = http.accept().unwrap();
        let t = now();
        drop(m);
        assert!(now() - t < 2.0, "结束太慢：{}", now() - t);
        until(4.0, "线程结束", || Arc::strong_count(&alive) == 1);
    }

    #[test]
    fn refusals_are_not_repeated() {
        let (port, seen) = udp(|r| vec![if r[0] == 2 { pcp_answer(r, 8, WAN, 60) } else { vec![0, 0x80 | r[1], 0, 4] }]);
        let mut w = Worker::new(INNER, env(port, SHUT), || ());
        w.route = (w.env.route)();
        assert!(w.pcp(LEASE).is_none() && w.pmp(LEASE).is_none());
        assert_eq!((seen.recv().unwrap()[0], seen.recv().unwrap()[0]), (2, 0));
        assert!(seen.try_recv().is_err());
        // 续约被拒，换别的办法，不把同一个请求马上再发一遍。
        let mut n = 0;
        let (port, seen) = udp(move |r| {
            n += 1;
            vec![pcp_answer(r, if n == 1 { 0 } else { 2 }, WAN, 100)]
        });
        let (m, woken) = start(env(port, SHUT));
        woken.recv_timeout(Duration::from_secs(1)).unwrap();
        m.refresh();
        let kinds = [(); 3].map(|_| seen.recv_timeout(Duration::from_secs(1)).unwrap()[0]);
        assert_eq!(kinds, [2, 2, 0]);
        drop(m);
        // 别的版本，即使结果码为 0 也不能当真。
        let req = pcp_request(LO, &w.id, INNER, LEASE);
        let mut b = pcp_answer(&req, 0, WAN, 60);
        assert!(matches!(pcp_reply(&b, &req), Reply::Good(_)));
        b[0] = 1;
        assert!(matches!(pcp_reply(&b, &req), Reply::Refused));
    }

    #[test]
    fn retries_back_off() {
        let (tx, rx) = channel();
        let mut e = env(SHUT, SHUT);
        e.retry = 0.05;
        e.route = Box::new(move || {
            let _ = tx.send(now());
            None
        });
        let (m, _woken) = start(e);
        let next = || rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let mut last = next();
        // 云端的 macOS 机器很忙，常常晚几十毫秒才醒。
        let late = if cfg!(target_os = "macos") { 0.3 } else { 0.05 };
        for i in 0..5 {
            let (t, want) = (next(), 0.05 * f64::powi(2.0, i));
            assert!((want * 0.49..want + late).contains(&(t - last)), "第 {i} 次间隔 {}", t - last);
            last = t;
        }
        // 刷新立刻重试，间隔从头算起。
        m.refresh();
        assert!(next() - last < late);
        last = next();
        assert!(next() - last < 0.1 + late);
    }

    /// 只有第一次查询时有网络。
    fn once() -> Box<dyn Fn() -> Option<Route> + Send> {
        let calls = AtomicU64::new(0);
        Box::new(move || (calls.fetch_add(1, Relaxed) == 0).then_some(Route { gateway: Some(LO), local: LO }))
    }

    #[test]
    fn lost_mapping_expires() {
        // 续约失败时先保留映射，到期才撤下。
        let (port, _seen) = udp(|r| vec![pcp_answer(r, 0, WAN, 1)]);
        let mut e = env(port, SHUT);
        e.route = once(); // 之后的尝试立刻失败，不必等搜索
        let (m, woken) = start(e);
        woken.recv_timeout(Duration::from_secs(1)).unwrap();
        let t = now();
        assert!(m.external().is_some());
        woken.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(m.external().is_none());
        assert!((0.9..1.3).contains(&(now() - t)), "应当在租期到时撤下：{}", now() - t);
        // 主动刷新时断网，立即撤下，不等到期。
        let (port, _seen) = udp(|r| vec![pcp_answer(r, 0, WAN, 100)]);
        let mut e = env(port, SHUT);
        e.route = once();
        let (m, _woken) = start(e);
        until(1.0, "映射", || m.external().is_some());
        m.refresh();
        until(0.5, "撤下", || m.external().is_none());
    }

    #[test]
    fn revokes_even_when_the_last_refresh_failed() {
        // 刷新还没有做完就退出：查网关时停一下，保证停止标志先设好。
        let (port, seen) = udp(|r| vec![pcp_answer(r, 0, WAN, 100)]);
        let mut e = env(port, SHUT);
        e.route = Box::new(|| {
            std::thread::sleep(Duration::from_millis(50));
            Some(Route { gateway: Some(LO), local: LO })
        });
        let (m, woken) = start(e);
        woken.recv_timeout(Duration::from_secs(1)).unwrap();
        m.refresh();
        drop(m);
        assert_eq!(be32(&seen.try_iter().last().unwrap(), 4), 0, "没有撤销");
        // 刷新失败，外部地址已经撤下，但路由器上的映射还在。
        let (port, seen) = udp(|r| vec![pcp_answer(r, 0, WAN, 100)]);
        let mut e = env(port, SHUT);
        e.route = once();
        let (m, woken) = start(e);
        woken.recv_timeout(Duration::from_secs(1)).unwrap();
        m.refresh();
        woken.recv_timeout(Duration::from_secs(1)).unwrap();
        assert!(m.external().is_none());
        drop(m);
        assert_eq!(be32(&seen.try_iter().last().unwrap(), 4), 0, "没有撤销");
    }

    #[test]
    fn keeps_the_port_after_a_failed_refresh() {
        // 只许永久映射、又不许覆盖的路由器：恢复后要认得自己的旧映射，否则每次都多占一个端口，永远留在路由器上。
        let r = igd(WAN, |t, req| {
            let taken = t.contains_key(&arg(req, "NewExternalPort").parse().unwrap());
            if taken { Some(718) } else { (arg(req, "NewLeaseDuration") != "0").then_some(725) }
        });
        let mut e = env(SHUT, r.ssdp);
        let calls = AtomicU64::new(0);
        e.route = Box::new(move || (calls.fetch_add(1, Relaxed) != 1).then_some(Route { gateway: Some(LO), local: LO }));
        let (m, woken) = start(e);
        let wait = || woken.recv_timeout(Duration::from_secs(3)).unwrap();
        wait();
        let ext = port_of(&m);
        m.refresh();
        wait(); // 撤下
        wait(); // 恢复
        assert_eq!((port_of(&m), r.table.lock().unwrap().len()), (ext, 1));
        drop(m);
        assert!(r.table.lock().unwrap().is_empty());
    }

    #[test]
    fn sends_nothing_new_after_stop() {
        let (ssdp, asked) = udp(|_| vec![]);
        let trap = TcpListener::bind((LO, 0)).unwrap();
        trap.set_nonblocking(true).unwrap();
        let mut w = Worker::new(INNER, env(SHUT, ssdp), || ());
        w.shared.stop.store(true, Relaxed);
        w.held = Some(Method::Pcp);
        assert!(!w.attempt());
        assert!(w.held.is_none(), "换了网络，不能再向新路由器续约或撤销旧映射");
        let url = Url::parse(&format!("http://{}/", trap.local_addr().unwrap())).unwrap();
        assert_eq!(w.http(&url, "GET", "", ""), None);
        assert_eq!(trap.accept().unwrap_err().kind(), ErrorKind::WouldBlock, "停止后还在连接");
        assert!(asked.recv_timeout(Duration::from_millis(100)).is_err(), "停止后还在搜索");
    }

    #[test]
    fn moves_to_the_new_network() {
        let (a, b) = (LO, Ipv4Addr::new(127, 0, 0, 3));
        let wan2 = Ipv4Addr::new(10, 1, 2, 3);
        let (port, seen_a) = udp_at(a, 0, |r| vec![pcp_answer(r, 0, WAN, 100)]);
        let (_, seen_b) = udp_at(b, port, move |r| vec![pcp_answer(r, 0, wan2, 100)]);
        let at = Arc::new(Mutex::new(Route { gateway: Some(a), local: LO }));
        let mut e = env(port, SHUT);
        let route = at.clone();
        e.route = Box::new(move || Some(*route.lock().unwrap()));
        let (m, _woken) = start(e);
        until(1.0, "映射", || m.external().is_some());
        let first = seen_a.recv().unwrap();
        m.refresh();
        assert_eq!(seen_a.recv_timeout(Duration::from_secs(1)).unwrap()[..44], first[..44], "网络没变，请求应当相同");
        at.lock().unwrap().gateway = Some(b);
        m.refresh();
        until(1.0, "新映射", || m.external().is_some_and(|a| a.ip() == wan2));
        assert!(m.double_nat());
        let second = seen_b.recv().unwrap();
        assert_ne!(first[24..36], second[24..36], "换网络后随机数应当更换");
        drop(m);
        assert_eq!(be32(&seen_b.try_iter().last().unwrap(), 4), 0);
        assert!(seen_a.try_recv().is_err());
    }

    #[test]
    fn rejects_useless_grants() {
        // 0.0.0.0、太短的租期、端口 0 都不算映射；超长的租期按一天算。
        for (ip, lease, port, good) in [
            (Ipv4Addr::UNSPECIFIED, 100, 5000u16, false),
            (Ipv4Addr::new(224, 0, 0, 1), 100, 5000, false),
            (WAN, 0, 5000, false),
            (WAN, 100, 0, false),
            (WAN, u32::MAX, 5000, true),
        ] {
            let (at, _seen) = udp(move |r| {
                let mut b = pcp_answer(r, 0, ip, 0);
                b[4..8].copy_from_slice(&lease.to_be_bytes());
                b[42..44].copy_from_slice(&port.to_be_bytes());
                vec![b]
            });
            let mut w = Worker::new(INNER, env(at, SHUT), || ());
            w.route = (w.env.route)();
            assert_eq!(w.map(Method::Pcp), good, "{ip} {lease} {port}");
            assert!(w.mapping.is_none_or(|m| m.lease == 86_400.0));
        }
    }

    #[test]
    fn urls_stay_on_the_host() {
        let u = Url::parse("HTTP://192.168.1.1:5000/a/b.xml").unwrap();
        assert_eq!((u.host.to_string(), &u.path[..]), ("192.168.1.1:5000".into(), "/a/b.xml"));
        assert_eq!(Url::parse("http://192.168.1.1").unwrap(), Url { host: "192.168.1.1:80".parse().unwrap(), path: "/".into() });
        for (s, want) in [("c", "/a/c"), ("/c?d=1", "/c?d=1"), ("http://192.168.1.1:80/x", "/x"), ("//evil.com/x", "//evil.com/x")] {
            assert_eq!(u.join(s).unwrap().path, want);
        }
        for s in ["http://192.168.1.2/x", "https://192.168.1.1/", "http://router/x", "/a b", "/a\r\nX: y", "/é"] {
            assert_eq!(u.join(s), None, "{s}");
        }
        for s in ["", "http:/", "http://", "http://1.2.3.4:0/", "http://1.2.3.4:99999/", "http://a@1.2.3.4/", "http://[::1]/", "hëttp:///"] {
            assert_eq!(Url::parse(s), None, "{s}");
        }
    }

    #[test]
    fn ssdp_answers_are_checked() {
        let host = Ipv4Addr::new(192, 168, 1, 1);
        let msg = |st: &str, url: &str| format!("HTTP/1.1 200 OK\r\nST: {st}\r\nLOCATION: {url}\r\n\r\n").into_bytes();
        let ours = "urn:schemas-upnp-org:device:InternetGatewayDevice:2";
        assert!(ssdp_location(&msg(ours, "http://192.168.1.1:80/x"), host).is_some());
        assert!(ssdp_location(&msg(ours, "http://192.168.1.2:80/x"), host).is_none());
        assert!(ssdp_location(&msg("upnp:rootdevice", "http://192.168.1.1:80/x"), host).is_none());
        assert!(ssdp_location(b"NOTIFY * HTTP/1.1\r\nST: x\r\n\r\n", host).is_none());
    }

    #[test]
    fn descriptions() {
        let from = Url::parse("http://192.168.1.1:5000/d/r.xml").unwrap();
        let found = services(DESC, &from);
        assert_eq!(found.iter().map(|c| &c.url.path[..]).collect::<Vec<_>>(), ["/ppp", "/d/ctl/IP?a=1&b=2"]);
        // URLBase 可以换端口，不能换主机；带命名空间前缀也要认得。
        for (base, port) in [("http://192.168.1.1:99/z/", 99), ("http://192.168.1.9/", 5000), ("", 5000)] {
            let x = format!(
                "<r><URLBase>{base}</URLBase><d:service a='1'><d:serviceType>{}</d:serviceType><d:controlURL>/c</d:controlURL></d:service></r>",
                SERVICES[1]
            );
            let found = services(&x, &from);
            assert_eq!((found[0].url.host.port(), found[0].service), (port, SERVICES[1]));
        }
        assert_eq!(tag("<a><bc>1</bc><b/><b>2</b></a>", "b"), Some(("", "<b>2</b></a>")));
        assert_eq!(tag("<x:b> 2 </x:b>3", "b"), Some(("2", "3")));
        assert!(tag("</b><b>", "b").is_none() && tag("<b", "b").is_none() && tag("", "b").is_none());
        let one = "<service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/c</controlURL></service>";
        assert_eq!(services(&one.repeat(100), &from).len(), 8);
        // 重复到上限的各种残缺标签，用时应与长度成正比。
        let t = now();
        for x in ["<", ">", "<service>", "</service>", "<service/>", "<service></service>", "<service><serviceType>"] {
            services(&x.repeat(HTTP_MAX as usize / x.len()), &from);
        }
        assert!(now() - t < 0.5);
    }

    #[test]
    fn http_framing_and_limits() {
        let read = |s: &str| read_http(s.as_bytes());
        assert_eq!(read("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nabc"), Some((200, "ab".into())));
        assert_eq!(read("HTTP/1.0 500 X\nfoo\n\nabc"), Some((500, "abc".into())));
        assert_eq!(read("HTTP/1.1 200 OK\r\ntransfer-encoding: Chunked\r\n\r\n2\r\nab\r\n1 ;x\r\nc\r\n0\r\n\r\n"), Some((200, "abc".into())));
        for bad in [
            "",
            "HTTP/1.1 200 OK\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nabc",
            "HTTP/1.1 200 OK\r\nContent-Length: 99999999999999999999\r\n\r\nabc",
            "HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551615\r\n\r\nabc",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\nabc",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n-1\r\nabc",
        ] {
            assert_eq!(read(bad), None, "{bad}");
        }
        // 没有尽头的应答。
        assert_eq!(read_http(io::repeat(b'a')), None);
        assert_eq!(read_http(io::repeat(b'\n')), None);
        let (_, body) = read_http(b"HTTP/1.1 200 OK\r\n\r\n".chain(io::repeat(b'x'))).unwrap();
        assert!(body.len() < HTTP_MAX as usize);
        // 每次只给一个字节，拖着不结束。
        let l = TcpListener::bind((LO, 0)).unwrap();
        let s = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        std::thread::spawn(move || {
            let mut s = l.accept().unwrap().0;
            while s.write_all(b"x").is_ok() {
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        let t = now();
        assert_eq!(read_http(Timed(s, now() + 0.3)), None);
        assert!((0.25..0.6).contains(&(now() - t)));
    }

    #[test]
    fn finds_the_gateway() {
        let head = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n";
        let row = |to: &str, via: [u8; 4], flags: &str, metric: u32, mask: &str| {
            format!("eth0\t{to}\t{:08X}\t{flags}\t0\t0\t{metric}\t{mask}\t0\t0\t0\n", u32::from_ne_bytes(via))
        };
        let zero = "00000000";
        let text = [
            head.into(),
            row(zero, [10, 0, 0, 9], "0003", 600, zero),
            row(zero, [10, 0, 0, 1], "0003", 100, zero),
            row(zero, [10, 0, 0, 2], "0002", 1, zero),       // 没有启用
            row(zero, [0; 4], "0001", 0, zero),              // 隧道，没有网关
            row(zero, [10, 0, 0, 3], "0003", 0, "00000080"), // 0/1，不是默认路由
            row("0000000A", [10, 0, 0, 4], "0003", 0, "000000FF"),
        ];
        assert_eq!(parse_proc(&text.concat()), Some([10, 0, 0, 1].into()));
        assert_eq!(parse_proc(head), None);
        // 开着 VPN 的机器上，两种办法的结果可以不同，但内核答的网关总该在表里。
        #[cfg(target_os = "linux")]
        if let Some(g) = ask_kernel() {
            let hex = format!("\t{:08X}\t", u32::from_ne_bytes(g.octets()));
            assert!(std::fs::read_to_string("/proc/net/route").unwrap().contains(&hex), "{g}");
        }
        let mut b = vec![0; 28];
        b[4] = 24u16.to_ne_bytes()[0];
        b[5] = 24u16.to_ne_bytes()[1];
        for (kind, x) in [(15u16, [254, 0, 0, 0]), (1, [1, 1, 1, 1]), (5, [10, 0, 0, 1])] {
            b.extend([8u16.to_ne_bytes(), kind.to_ne_bytes()].concat());
            b.extend(x);
        }
        assert_eq!(parse_netlink(&b), Some([10, 0, 0, 1].into()));
        assert_eq!(parse_netlink(&b[..b.len() - 1]), None);

        // macOS 的路由表：目的、网关、掩码；默认路由的掩码长度为 0。
        let msg = |flags: u32, via: &[u8], mask: &[u8]| {
            let mut b = vec![0u8; RT_HEAD];
            b[8..12].copy_from_slice(&(flags | 3).to_ne_bytes());
            b[12..16].copy_from_slice(&7u32.to_ne_bytes());
            b.extend([16, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            b.extend(via);
            b.extend(mask);
            let n = b.len() as u16;
            b[..2].copy_from_slice(&n.to_ne_bytes());
            b
        };
        let via = |x: u8| [16, 2, 0, 0, 192, 168, 1, x, 0, 0, 0, 0, 0, 0, 0, 0];
        let link = [20, 18, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let half = msg(0, &via(9), &[5, 0, 0, 0, 128, 0, 0, 0]);
        let scoped = msg(0x100_0000, &via(2), &[0; 4]);
        let tunnel = msg(0, &link, &[0; 4]);
        let main = msg(0, &via(1), &[0; 4]);
        let table = [half, scoped, tunnel, main].concat();
        assert_eq!(parse_bsd(&table), Some([192, 168, 1, 1].into()));
        assert_eq!(parse_bsd(&table[..table.len() - 1]), Some([192, 168, 1, 2].into()));

        let ip = |x: [u8; 4]| u32::from_ne_bytes(x);
        let row = |to, mask, via, kind, metric| [to, mask, 0, via, 5, kind, 3, 0, 0, metric, 0, 0, 0, 0];
        let rows = [
            row(0, 0, ip([10, 0, 0, 1]), 4, 50),
            row(0, 0, ip([10, 0, 0, 2]), 4, 25),
            row(0, 0, ip([10, 0, 0, 3]), 3, 1),
            row(0, ip([128, 0, 0, 0]), ip([10, 0, 0, 4]), 4, 1),
            row(0, 0, ip([10, 0, 0, 5]), 4, 0), // 超出条数，是缓冲里的垃圾
        ];
        let table: Vec<u32> = [4].into_iter().chain(rows.concat()).collect();
        assert_eq!(parse_windows(&table), Some([10, 0, 0, 2].into()));
    }

    #[test]
    fn address_classes() {
        for (ip, inner, good) in [
            ("8.8.8.8", false, true),
            ("192.168.3.4", true, true),
            ("172.31.0.1", true, true),
            ("100.64.0.1", true, true),
            ("100.127.255.255", true, true),
            ("100.128.0.1", false, true),
            ("192.0.0.2", true, true),
            ("0.0.0.0", false, false),
            ("127.0.0.1", false, false),
            ("169.254.1.1", false, false),
            ("255.255.255.255", false, false),
        ] {
            let ip = ip.parse().unwrap();
            assert_eq!((shared_range(ip), usable(ip)), (inner, good), "{ip}");
        }
    }

    /// 随机字节，以及由合法内容改动、截断而来的字节，喂给所有解析器：不得 panic，也不得久拖。
    #[test]
    fn parsers_survive_garbage() {
        let mut r = Rng(7);
        let host = Ipv4Addr::new(192, 168, 1, 1);
        let from = Url::parse("http://192.168.1.1/a/b").unwrap();
        let req = pcp_request(LO, &Id::new(), INNER, LEASE);
        let http = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{DESC}\r\n0\r\n\r\n", DESC.len());
        let ssdp = "HTTP/1.1 200 OK\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nLOCATION: http://192.168.1.1:80/x\r\n\r\n";
        let mut route = vec![0u8; 36];
        route[4..6].copy_from_slice(&24u16.to_ne_bytes());
        route[28..32].copy_from_slice(&[8u16.to_ne_bytes(), 5u16.to_ne_bytes()].concat());
        let mut bsd = vec![0u8; RT_HEAD + 36];
        bsd[..2].copy_from_slice(&(RT_HEAD as u16 + 36).to_ne_bytes());
        (bsd[8], bsd[12], bsd[RT_HEAD], bsd[RT_HEAD + 16]) = (3, 7, 16, 16);
        let proc = "eth0 00000000 0100000A 0003 0 0 100 00000000 0 0 0\n";
        let seeds: [Vec<u8>; 8] = [
            pcp_answer(&req, 0, WAN, 100),
            pmp_answer(&pmp_request(9, INNER, 100), WAN, 9, 100),
            http.into(),
            ssdp.into(),
            DESC.into(),
            route,
            [bsd.clone(), bsd].concat(),
            proc.into(),
        ];
        let t = now();
        let mut hits = 0;
        for i in 0..60_000 {
            let mut b = if i % 9 == 8 { (0..r.below(200)).map(|_| r.next() as u8).collect() } else { seeds[i % 9].clone() };
            for _ in 0..r.below(4) {
                if !b.is_empty() {
                    let at = r.below(b.len() as u64) as usize;
                    b[at] = if r.below(2) == 0 { r.next() as u8 } else { b"<>/: \r\n\0"[r.below(8) as usize] };
                }
            }
            if r.below(4) == 0 {
                b.truncate(r.below(b.len() as u64 + 1) as usize);
            }
            hits += matches!(pcp_reply(&b, &req), Reply::Good(_)) as u32;
            hits += matches!(pmp_mapped(&b, INNER), Reply::Good(_)) as u32;
            let _ = pmp_address(&b);
            if let Some(u) = ssdp_location(&b, host) {
                assert!(*u.host.ip() == host && !u.path.contains(['\r', '\n', ' ']));
                hits += 1;
            }
            let text = String::from_utf8_lossy(&b);
            for c in services(&text, &from) {
                assert!(*c.url.host.ip() == host && !c.url.path.contains(['\r', '\n', ' ']));
                hits += 1;
            }
            let _ = (read_http(&b[..]), parse_netlink(&b), parse_bsd(&b), parse_proc(&text));
            let words: Vec<u32> = b.as_chunks().0.iter().map(|c| u32::from_ne_bytes(*c)).collect();
            let _ = parse_windows(&words);
        }
        assert!(hits > 10_000, "改动后的内容大多应当仍能解析，否则测不到深处");
        assert!(now() - t < 10.0);
    }
}
