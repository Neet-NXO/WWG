//! 套接字的建立、等待和接收。
use crate::stream::{Phase, SHAKE, Step, Stream, patience};
use crate::sys::{self, Ready, Source};
use crate::tx::{Listener, Port, Sock, Tx};
use crate::{BATCH, Batch, Kind, NetEvent, NetOpts, SockId, Waker, tls};
use rustls::{ClientConfig, ClientConnection, ServerConfig, ServerConnection};
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use std::collections::{HashMap, VecDeque};
use std::io::{self, ErrorKind};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::Arc;
use wwg_base::{Prefix, Watch, now, random_below};

/// 同一套接字一轮最多取这么多批，免得一条很忙的承载让其余的都等着。
const TURNS: usize = 4;
/// 未确认的连接最多这么多，满了就从占得最多的来源里关掉最早的：合法的连接一两个往返就能确认。
///
/// 来源在 IPv4 上是一个地址，在 IPv6 上是一个 /48。不另设每个来源的上限：同一个 NAT 后面可以有很多成员，
/// 控制器重启后一起连来，上限小了会反复关掉正要轮到的那些；而名额没用完时，占得多并不妨碍别人。
const GUESTS: usize = if wwg_base::SMALL { 32 } else { 256 };
/// 每个监听套接字一轮最多接受这么多。
const ACCEPTS: usize = 16;
/// 替陌生人处理 TLS 每花一秒，之后歇这么多秒：一次握手约 1 ms，大量连接不能挤占正常收发。
const REST: f64 = 3.0;
/// 发起连接（含 TLS 握手）的期限，秒。
const DIAL: f64 = 15.0;

/// 全部承载套接字。只能在一个线程里使用；其他线程用 `waker` 唤醒它。
pub struct Net {
    pub tx: Tx,
    opts: NetOpts,
    poll: sys::Poller,
    rx: sys::Rx,
    keys: Vec<[u8; 32]>,
    client: Option<Arc<ClientConfig>>,
    server: Option<Arc<ServerConfig>>,
    events: VecDeque<NetEvent>,
    ready: Vec<Ready>,
    todo: Vec<SockId>, // 本轮有数据的套接字
    next: Vec<SockId>, // 取满四批仍未取完的流，留到下一轮
    at: usize,
    turn: usize,
    clear: bool,
    due: f64,                // 最早的期限；可能偏早，不会偏晚
    hands: VecDeque<SockId>, // 有事要做的陌生人（TLS），先来先做
    rest: f64,               // 到这时才继续
}

impl Net {
    pub fn new(opts: NetOpts) -> io::Result<Net> {
        Ok(Net {
            tx: Tx::new(),
            opts,
            poll: sys::Poller::new()?,
            rx: sys::Rx::new(),
            keys: vec![],
            client: None,
            server: None,
            events: VecDeque::new(),
            ready: vec![],
            todo: vec![],
            next: vec![],
            at: 0,
            turn: 0,
            clear: true,
            due: f64::INFINITY,
            hands: VecDeque::new(),
            rest: 0.0,
        })
    }

    /// 系统的路由表里不经隧道的部分：网段和网卡编号，编号为 0 时听系统的。从此承载只走这些网卡，哪怕隧道的路由
    /// 盖住了对端；都到不了的报不可达。网络变化时要重新设，已经建立的流不受影响。
    #[cfg(target_vendor = "apple")]
    pub fn set_paths(&mut self, list: Vec<(Prefix, u32)>) {
        self.opts.paths.set(list);
    }
    /// 端口为 0 时用加密随机数在 1024–65535 里选。IPv6 套接字只收 IPv6。
    pub fn open_udp(&mut self, bind: SocketAddr) -> io::Result<SockId> {
        let udp = pick_port(bind, |at| sys::Udp::bind(at, &self.opts))?;
        self.insert(Sock::Udp(Port { udp, v6: bind.is_ipv6(), faults: 0 }))
    }
    /// 直接放在 IP 里的承载，协议号 proto。仅 Linux，需要 CAP_NET_RAW。地址里的端口没有意义，收到的总是 0。
    pub fn open_raw(&mut self, v6: bool, proto: u8) -> io::Result<SockId> {
        // 这些协议号由内核自己处理，收到的会是别人的包。
        if matches!(proto, 0 | 1 | 6 | 17 | 58 | 255) {
            return Err(io::Error::new(ErrorKind::InvalidInput, format!("协议号 {proto} 不能用于承载")));
        }
        let udp = sys::Udp::raw(v6, proto, &self.opts)?;
        self.insert(Sock::Udp(Port { udp, v6, faults: 0 }))
    }
    /// TLS 监听用的证书和私钥。只对第一次开始 TLS 监听之前的调用有效。
    pub fn set_cert(&mut self, cert: (std::path::PathBuf, std::path::PathBuf)) {
        self.opts.cert = Some(cert);
    }
    /// 接受 TCP 或 TLS 连接。端口为 0 时随机选。
    pub fn listen(&mut self, kind: Kind, bind: SocketAddr) -> io::Result<SockId> {
        let tls = match kind {
            Kind::Tcp => None,
            Kind::Tls => {
                if self.server.is_none() {
                    self.server = Some(tls::server(self.opts.cert.as_ref())?);
                }
                self.server.clone()
            }
            _ => return Err(ErrorKind::InvalidInput.into()),
        };
        let sock = pick_port(bind, |at| {
            let s = self.tcp(at)?;
            #[cfg(unix)] // Windows 上这个选项允许别人抢占端口
            s.set_reuse_address(true)?;
            s.bind(&at.into())?;
            s.listen(1024)?;
            Ok(s)
        })?;
        self.insert(Sock::Listen(Listener { sock: sock.into(), tls, retry: f64::INFINITY }))
    }
    /// 发起 TCP 或 TLS 连接，立即返回；结果以 `Connected` 或 `Closed` 事件给出，最长 15 秒。
    /// key 是接受方的流密钥。sni 为空时不发送 SNI；TCP 上忽略。
    pub fn connect(&mut self, kind: Kind, to: SocketAddr, key: &[u8; 32], sni: &str) -> io::Result<SockId> {
        let tls = match kind {
            Kind::Tcp => None,
            Kind::Tls => {
                let c = self.client.get_or_insert_with(|| tls::client(self.opts.verify)).clone();
                Some(ClientConnection::new(c, tls::name(sni, to.ip())?).map_err(io::Error::other)?.into())
            }
            _ => return Err(ErrorKind::InvalidInput.into()),
        };
        let s = self.tcp(to)?;
        sys::steer(SockRef::from(&s), to, &self.opts)?;
        match s.connect(&to.into()) {
            Err(e) if !sys::pending(&e) => return Err(e),
            _ => {}
        }
        let s: TcpStream = s.into();
        sys::tune(&s);
        self.due = self.due.min(now() + DIAL);
        self.insert(Sock::Stream(Box::new(Stream::new(s, tls, to, None, *key, DIAL))))
    }
    fn tcp(&self, at: SocketAddr) -> io::Result<Socket> {
        let s = Socket::new(Domain::for_address(at), Type::STREAM, Some(Protocol::TCP))?;
        s.set_nonblocking(true)?;
        if at.is_ipv6() {
            s.set_only_v6(true)?;
        }
        sys::tag(SockRef::from(&s), at.is_ipv6(), &self.opts)?;
        Ok(s)
    }
    fn insert(&mut self, s: Sock) -> io::Result<SockId> {
        let id = self.tx.table.insert(s).ok_or_else(|| io::Error::other("套接字太多"))?;
        let source = match self.tx.table.get(id) {
            Some(Sock::Udp(p)) => Source::Udp(&p.udp),
            Some(Sock::Listen(l)) => Source::Listen(&l.sock),
            Some(Sock::Stream(s)) => Source::Stream(&s.sock),
            None => return Err(ErrorKind::NotFound.into()),
        };
        if let Err(e) = self.poll.add(source, id) {
            self.tx.table.remove(id);
            return Err(e);
        }
        Ok(id)
    }

    /// 接受连接时可用的流密钥，依次尝试；影响之后的认证，不影响已打开的流。
    pub fn set_stream_keys(&mut self, keys: Vec<[u8; 32]>) {
        self.keys = keys;
    }
    /// 对方的握手消息通过了认证：可以向它发送应答，但最晚留到 until，仍计入未确认的数量。
    ///
    /// 单凭握手消息不能长期占着连接：持有过期密钥的人也发得出来。所以只有第一次调用起作用，反复握手不能续期。
    pub fn admit(&mut self, sock: SockId, until: f64) {
        if let Some(s) = self.guest(sock).filter(|s| s.mute) {
            (s.mute, s.deadline) = (false, until);
            self.due = self.due.min(until);
        }
    }
    /// 这条流上收到过通过认证的会话包，从此可以向它发送，也不再有时间限制。
    ///
    /// 流的开头可以被旁观者录下来重放，所以要等内层的包通过认证。长期没有往来的流由上层关闭。
    pub fn confirm(&mut self, sock: SockId) {
        if let Some(s) = self.guest(sock) {
            (s.guest, s.mute, s.deadline) = (false, false, f64::INFINITY);
        }
    }
    fn guest(&mut self, sock: SockId) -> Option<&mut Stream> {
        match self.tx.table.get_mut(sock)? {
            Sock::Stream(s) if s.guest && s.phase == Phase::Open => Some(s),
            _ => None,
        }
    }
    /// 关闭，不再有这个编号的事件和数据。已写入 `tx` 的内容会先尽量发出。
    /// 还没有准许发送的流在内部按认证失败处理，隔一段时间才真正关闭。
    pub fn close(&mut self, sock: SockId) {
        // 已经排着、还没取走的事件也不要了。
        self.events.retain(|e| match *e {
            NetEvent::Accepted { sock: s, .. } | NetEvent::Connected(s) | NetEvent::Closed(s) => s != sock,
        });
        if let Some(Sock::Stream(s)) = self.tx.table.get_mut(sock) {
            s.reported = false;
        }
        self.end(sock, false);
    }
    /// 发往 to 时，系统会从哪个本机地址发出。不会真的发包。
    pub fn source(&self, to: SocketAddr) -> Option<IpAddr> {
        let s = Socket::new(Domain::for_address(to), Type::DGRAM, Some(Protocol::UDP)).ok()?;
        sys::tag(SockRef::from(&s), to.is_ipv6(), &self.opts).ok()?;
        sys::steer(SockRef::from(&s), to, &self.opts).ok()?;
        s.connect(&to.into()).ok()?;
        s.local_addr().ok()?.as_socket().map(|a| a.ip())
    }
    pub fn local(&self, sock: SockId) -> Option<SocketAddr> {
        match self.tx.table.get(sock)? {
            Sock::Udp(p) => p.udp.local(),
            Sock::Listen(l) => l.sock.local_addr().ok(),
            Sock::Stream(s) => s.sock.local_addr().ok(),
        }
    }
    /// 这个对象可读时 `wait` 也返回。电平触发：上层每轮都要把它读空，否则 `wait` 不会等待。
    pub fn watch(&mut self, w: Watch) -> io::Result<()> {
        self.poll.watch(w)
    }
    pub fn waker(&self) -> Waker {
        self.poll.waker()
    }
    pub fn opts(&self) -> &NetOpts {
        &self.opts
    }

    /// 等到有事可做，或过了 timeout 秒（`f64::INFINITY` 为一直等）。也可能提早返回。
    pub fn wait(&mut self, timeout: f64) {
        // 流是边沿触发的，没取完的要自己记着；UDP 会再次报告。
        self.todo.drain(..self.at);
        self.todo.append(&mut self.next);
        self.todo.retain(|&id| matches!(self.tx.table.get(id), Some(Sock::Stream(_))));
        (self.at, self.turn) = (0, 0);
        let relieved = std::mem::take(&mut self.tx.relieved);
        let mut left = if self.todo.is_empty() && self.events.is_empty() && !relieved { timeout } else { 0.0 };
        if !self.hands.is_empty() {
            left = left.min(self.rest - now());
        }
        if self.due < f64::INFINITY {
            left = left.min(self.due - now());
        }
        let mut ready = std::mem::take(&mut self.ready);
        self.clear = !self.poll.wait(left, &mut ready);
        for r in ready.drain(..) {
            match self.tx.table.get_mut(r.token) {
                Some(Sock::Udp(_)) => self.todo.push(r.token),
                Some(Sock::Listen(_)) => self.accept(r.token),
                Some(Sock::Stream(s)) => {
                    s.readable |= r.read;
                    s.writable |= r.write;
                    if !s.stranger() {
                        self.drive(r.token);
                    } else if !std::mem::replace(&mut s.queued, true) {
                        self.hands.push_back(r.token);
                    }
                }
                None => {}
            }
        }
        self.ready = ready;
        // 名单里已经关闭的随手去掉，不占时间。
        while !self.hands.is_empty()
            && now() >= self.rest
            && let Some(id) = self.hands.pop_front()
        {
            if let Some(Sock::Stream(s)) = self.tx.table.get_mut(id) {
                s.queued = false;
                let t = now();
                self.drive(id);
                let t1 = now();
                self.rest = t1 + REST * (t1 - t);
            }
        }
        if self.due < f64::INFINITY && now() >= self.due {
            self.sweep();
        }
    }

    /// 已到达的一批。None 表示本轮取完，应当先去处理别的事，再调用 `wait`。
    pub fn recv(&mut self) -> Option<Batch<'_>> {
        let (sock, n) = loop {
            let &id = self.todo.get(self.at)?;
            let mut stream = false;
            let (n, done) = match self.tx.table.get_mut(id) {
                Some(Sock::Udp(p)) => match p.udp.recv(&mut self.rx) {
                    Ok(x) => {
                        p.faults = 0;
                        x
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => (0, true),
                    Err(_) => {
                        // 多半是之前发出的包引起的 ICMP 错误，读一次就清掉了；一直出错说明套接字已失效。
                        p.faults += 1;
                        if p.faults >= 100 {
                            self.events.push_back(NetEvent::Closed(id));
                            self.lose(id);
                        }
                        (0, false)
                    }
                },
                Some(Sock::Stream(s)) if s.phase == Phase::Open => {
                    stream = true;
                    let n = s.frames(&mut self.rx.pkts, &mut self.tx.pool);
                    self.rx.give(n);
                    let bad = s.bad;
                    if n == 0 && (s.eof || bad) {
                        self.end(id, bad);
                        (0, true)
                    } else {
                        (n, n < BATCH && !s.eof && !s.bad && !s.readable)
                    }
                }
                _ => (0, true),
            };
            self.turn += 1;
            // 流读了一阵却没有内容，也让给别人。
            if done || self.turn == TURNS || stream && n == 0 {
                self.at += 1;
                self.turn = 0;
                self.clear &= done;
                if !done && stream {
                    self.next.push(id);
                } else if let Some(Sock::Stream(s)) = self.tx.table.get_mut(id) {
                    s.queued = false;
                }
            }
            if n > 0 {
                break (id, n);
            }
        };
        Some(Batch { sock, pkts: &mut self.rx.pkts[..n] })
    }
    /// 要闲一阵了：归还预备好的收包缓冲。它们散落在各处，每个都会占住一整块内存。
    pub fn relax(&mut self) {
        self.rx.pkts.iter_mut().for_each(|p| p.buf = Default::default());
        self.rx.give(self.rx.pkts.len());
    }
    /// 本轮是否把内核里的都取完了。为 false 时，晚到的包可能只是还没读到。
    pub fn drained(&self) -> bool {
        self.clear && self.at >= self.todo.len()
    }
    pub fn event(&mut self) -> Option<NetEvent> {
        self.events.pop_front()
    }

    /// 推进一条流。
    fn drive(&mut self, id: SockId) {
        let Some(Sock::Stream(s)) = self.tx.table.get_mut(id) else { return };
        match s.step(&self.keys, &mut self.tx.pool) {
            Step::Idle => {}
            Step::Opened => {
                s.reported = true;
                self.events.push_back(match s.listener {
                    Some(listener) => NetEvent::Accepted { sock: id, listener, remote: s.peer },
                    None => NetEvent::Connected(id),
                });
            }
            Step::Gone => return self.lose(id),
        }
        self.due = self.due.min(s.deadline);
        if s.waiting() && !s.queued {
            s.queued = true;
            self.todo.push(id);
        }
    }
    /// 不再使用；bad 表示因为收到的内容不合法。
    fn end(&mut self, id: SockId, bad: bool) {
        let Some(Sock::Stream(s)) = self.tx.table.get_mut(id) else { return self.lose(id) };
        if s.eof || s.finish(bad, &mut self.tx.pool) {
            return self.lose(id);
        }
        if std::mem::replace(&mut s.reported, false) {
            self.events.push_back(NetEvent::Closed(id));
        }
        self.drive(id);
    }
    /// 立即关闭。
    fn lose(&mut self, id: SockId) {
        self.tx.release(id);
        self.poll.remove(id);
        if let Some(Sock::Stream(s)) = self.tx.table.remove(id)
            && s.reported
        {
            self.events.push_back(NetEvent::Closed(id));
        }
    }

    fn accept(&mut self, id: SockId) {
        for _ in 0..ACCEPTS {
            let Some(Sock::Listen(l)) = self.tx.table.get_mut(id) else { return };
            l.retry = f64::INFINITY;
            match l.sock.accept() {
                Ok((sock, peer)) => {
                    let tls = l.tls.clone();
                    let _ = self.welcome(id, sock, peer, tls); // 失败时这条连接随即关闭
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => return,
                Err(e) if matches!(e.kind(), ErrorKind::Interrupted | ErrorKind::ConnectionAborted) => {}
                Err(_) => {
                    // 多半是描述符用完。边沿触发不会再通知，过一会儿自己再试。
                    l.retry = now() + 0.5;
                    self.due = self.due.min(l.retry);
                    return;
                }
            }
        }
        if let Some(Sock::Listen(l)) = self.tx.table.get_mut(id) {
            (l.retry, self.due) = (0.0, 0.0); // 可能还有，下一轮接着取
        }
    }
    fn welcome(&mut self, listener: SockId, sock: TcpStream, peer: SocketAddr, tls: Option<Arc<ServerConfig>>) -> io::Result<()> {
        sock.set_nonblocking(true)?;
        sys::steer(SockRef::from(&sock), peer, &self.opts)?;
        sys::tune(&sock);
        self.make_room(peer.ip());
        let tls = tls.map(ServerConnection::new).transpose().map_err(io::Error::other)?.map(Into::into);
        let limit = if tls.is_some() { SHAKE } else { patience() };
        self.due = self.due.min(now() + limit);
        self.insert(Sock::Stream(Box::new(Stream::new(sock, tls, peer, Some(listener), [0; 32], limit))))?;
        Ok(())
    }
    /// 未确认的已满时关掉一条，给来自 from 的让位。
    fn make_room(&mut self, from: IpAddr) {
        // 一个用户往往分得一整个 IPv6 /56 甚至 /48，按 /64 算的话，一个人就能凑出几百个来源。
        let source = |a: IpAddr| Prefix::new(a, if a.is_ipv4() { 32 } else { 48 });
        let guests = || self.tx.table.iter().filter_map(|(id, s)| if let Sock::Stream(s) = s { s.guest.then_some((s, id)) } else { None });
        if guests().count() < GUESTS {
            return;
        }
        // 每个来源的条数和其中最早的一条；新来的这条也算上，它的来源占得多时就该由自己人让位。
        let mut by = HashMap::from([(source(from), (1, f64::INFINITY, 0))]);
        for (s, id) in guests() {
            let e = by.entry(source(s.peer.ip())).or_insert((0, f64::INFINITY, 0));
            e.0 += 1;
            if s.born < e.1 {
                (e.1, e.2) = (s.born, id);
            }
        }
        if let Some(e) = by.values().max_by(|a, b| a.0.cmp(&b.0).then(b.1.total_cmp(&a.1))) {
            self.lose(e.2);
        }
    }
    /// 处理到期的流和监听，重新算出最早的期限。
    fn sweep(&mut self) {
        let t = now();
        self.due = f64::INFINITY;
        for i in 0..self.tx.table.len() {
            let Some(id) = self.tx.table.nth(i) else { continue };
            match self.tx.table.get(id) {
                Some(Sock::Stream(s)) if s.deadline <= t => self.lose(id),
                Some(Sock::Stream(s)) => self.due = self.due.min(s.deadline),
                Some(Sock::Listen(l)) if l.retry <= t => self.accept(id),
                Some(Sock::Listen(l)) => self.due = self.due.min(l.retry),
                _ => {}
            }
        }
    }
}

/// 端口为 0 时随机选一个，被占用就换。不交给内核选：内核的选择范围窄，且有规律。
fn pick_port<T>(at: SocketAddr, bind: impl Fn(SocketAddr) -> io::Result<T>) -> io::Result<T> {
    if at.port() != 0 {
        return bind(at);
    }
    let mut left = 100;
    loop {
        let port = 1024 + random_below(65536 - 1024) as u16;
        left -= 1;
        match bind(SocketAddr::new(at.ip(), port)) {
            // 系统保留的端口段会报没有权限。
            Err(e) if left > 0 && matches!(e.kind(), ErrorKind::AddrInUse | ErrorKind::PermissionDenied) => {}
            r => return r,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    /// 几个陌生人的 TLS 握手同时到达：一轮只算一两个，其余排队，过后照样处理。
    #[test]
    fn handshakes_take_turns() {
        let mut n = Net::new(NetOpts::default()).unwrap();
        let l = n.listen(Kind::Tls, "127.0.0.1:0".parse().unwrap()).unwrap();
        let to = n.local(l).unwrap();
        let config = tls::client(false);
        let mut clients: Vec<TcpStream> = (0..20)
            .map(|_| {
                let mut s = TcpStream::connect(to).unwrap();
                let mut c = ClientConnection::new(config.clone(), tls::name("", to.ip()).unwrap()).unwrap();
                c.write_tls(&mut s).unwrap();
                s.set_nonblocking(true).unwrap();
                s
            })
            .collect();
        let (t, mut most) = (now(), 0);
        for s in &mut clients {
            while s.read(&mut [0]).is_err() {
                n.wait(1.0); // 歇够了自己会醒
                most = most.max(n.hands.len());
                assert!(now() - t < 5.0, "一直没有应答");
            }
        }
        assert!(most > 5, "{most}");
        // 都处理完之后不再定时醒来。应答被对方确认时，有的系统还会再通知一次。
        let t = now();
        while now() - t < 0.1 {
            n.wait(0.02);
        }
        assert!(n.hands.is_empty());
        let t = now();
        n.wait(0.05);
        assert!(now() - t > 0.049);
    }

    /// 陌生人的 TLS 握手来得比算得快时先来先做：后来的不能一直插在前面。
    #[test]
    fn handshakes_in_order() {
        let mut n = Net::new(NetOpts::default()).unwrap();
        let l = n.listen(Kind::Tls, "127.0.0.1:0".parse().unwrap()).unwrap();
        let to = n.local(l).unwrap();
        let mut hello = vec![];
        ClientConnection::new(tls::client(false), tls::name("", to.ip()).unwrap()).unwrap().write_tls(&mut hello).unwrap();
        let mut clients: Vec<(usize, TcpStream)> = vec![];
        let (mut opened, mut served) = (0, vec![]);
        let t = now();
        while served.len() < 60 {
            assert!(now() - t < 10.0);
            if opened < 200 {
                let mut s = TcpStream::connect(to).unwrap();
                s.write_all(&hello).unwrap();
                s.set_nonblocking(true).unwrap();
                clients.push((opened, s));
                opened += 1;
            }
            n.wait(0.001);
            clients.retain_mut(|(i, s)| {
                let done = s.read(&mut [0; 9000]).is_ok_and(|n| n > 0);
                if done {
                    served.push(*i);
                }
                !done
            });
        }
        assert!(served.iter().enumerate().all(|(a, b)| a == *b), "{served:?}");
    }

    /// 关闭之后不再有这个编号的事件，包括之前已经排着、还没取走的。
    #[test]
    fn no_events_after_close() {
        let mut n = Net::new(NetOpts::default()).unwrap();
        let l = n.listen(Kind::Tcp, "127.0.0.1:0".parse().unwrap()).unwrap();
        let to = n.local(l).unwrap();
        let s = [0; 2].map(|_| n.connect(Kind::Tcp, to, &[1; 32], "").unwrap());
        let t = now();
        while n.events.len() < 2 {
            n.wait(0.01);
            assert!(now() - t < 3.0);
        }
        n.close(s[0]);
        assert_eq!((n.event(), n.event()), (Some(NetEvent::Connected(s[1])), None));
    }

    /// 记下 TLS 1.3 客户端的流量密钥，用来造出 rustls 自己不会发的记录。
    #[derive(Debug, Default)]
    struct Tap(std::sync::Mutex<Vec<u8>>);
    impl rustls::KeyLog for Tap {
        fn log(&self, label: &str, _: &[u8], secret: &[u8]) {
            if label == "CLIENT_TRAFFIC_SECRET_0" {
                *self.0.lock().unwrap() = secret.to_vec();
            }
        }
    }
    struct Forger {
        suite: &'static rustls::Tls13CipherSuite,
        secret: Vec<u8>,
        key: wwg_crypto::Aead,
        iv: [u8; 12],
        seq: u64,
    }
    impl Forger {
        fn new(suite: &'static rustls::Tls13CipherSuite, secret: Vec<u8>) -> Forger {
            let (mut key, mut iv) = ([0; 32], [0; 12]);
            Self::expand(suite, &secret, "key", &mut key);
            Self::expand(suite, &secret, "iv", &mut iv);
            Forger { suite, secret, key: wwg_crypto::Aead::new(wwg_crypto::Cipher::Aes, &key), iv, seq: 0 }
        }
        /// HKDF-Expand-Label，附加内容为空。
        fn expand(suite: &rustls::Tls13CipherSuite, secret: &[u8], label: &str, out: &mut [u8]) {
            let info = [&[0, out.len() as u8, 6 + label.len() as u8][..], b"tls13 ", label.as_bytes(), &[0]].concat();
            suite.hkdf_provider.expander_for_okm(&rustls::crypto::tls13::OkmBlock::new(secret)).expand_slice(&[&info], out).unwrap();
        }
        fn record(&mut self, kind: u8, body: &[u8], out: &mut Vec<u8>) {
            let text = [body, &[kind]].concat();
            let head = [23, 3, 3, 0, text.len() as u8 + 16];
            let mut nonce = self.iv;
            nonce[4..].iter_mut().zip(self.seq.to_be_bytes()).for_each(|(a, b)| *a ^= b);
            let at = out.len();
            out.extend(head);
            out.resize(at + 5 + text.len() + 16, 0);
            self.key.seal(&nonce, &head, &text, &mut out[at + 5..]);
            self.seq += 1;
        }
        /// 换一次密钥，再发一条空记录：都不带内容，又都合法，而且互相把对方的次数限制清零，可以一直发下去。
        fn nothing(&mut self, out: &mut Vec<u8>) {
            self.record(22, &[24, 0, 0, 1, 0], out);
            let mut next = vec![0; self.secret.len()];
            Self::expand(self.suite, &self.secret, "traffic upd", &mut next);
            *self = Forger::new(self.suite, next);
            self.record(23, &[], out);
        }
    }
    /// 完成 TLS 握手，返回连接和造记录的工具。
    fn forged(n: &mut Net, to: SocketAddr) -> (TcpStream, Forger) {
        let tap = Arc::new(Tap::default());
        let mut config = (*tls::client(false)).clone();
        config.key_log = tap.clone();
        let mut c = ClientConnection::new(Arc::new(config), tls::name("", to.ip()).unwrap()).unwrap();
        let mut s = TcpStream::connect(to).unwrap();
        s.set_nonblocking(true).unwrap();
        while c.is_handshaking() || c.wants_write() {
            let _ = c.complete_io(&mut s);
            n.wait(0.001);
        }
        let Some(rustls::SupportedCipherSuite::Tls13(suite)) = c.negotiated_cipher_suite() else { panic!() };
        assert_eq!(suite.common.suite, rustls::CipherSuite::TLS13_AES_256_GCM_SHA384);
        s.set_nonblocking(false).unwrap();
        let secret = tap.0.lock().unwrap().clone();
        (s, Forger::new(suite, secret))
    }

    /// TLS 上的期限与常见的网站一样是固定的：每次都随机的话，多连几次就能认出来。
    #[test]
    fn tls_deadlines_are_fixed() {
        let mut n = Net::new(NetOpts::default()).unwrap();
        let l = n.listen(Kind::Tls, "127.0.0.1:0".parse().unwrap()).unwrap();
        let to = n.local(l).unwrap();
        // 从接受到期限，以及从现在到期限。
        let limits = |n: &Net| -> Vec<(f64, f64)> {
            n.tx.table.iter().filter_map(|(_, s)| if let Sock::Stream(s) = s { Some((s.deadline - s.born, s.deadline - now())) } else { None }).collect()
        };
        let _idle = [0; 3].map(|_| TcpStream::connect(to).unwrap());
        while limits(&n).len() < 3 {
            n.wait(0.1);
        }
        let _done = [0; 3].map(|_| forged(&mut n, to));
        for _ in 0..20 {
            n.wait(0.01); // 对方先做完，这边还要收它的最后一段
        }
        let limits = limits(&n);
        assert!(limits[..3].iter().all(|x| (x.0 - 10.0).abs() < 1e-6) && limits[3..].iter().all(|x| (28.0..30.0).contains(&x.1)), "{limits:?}");
    }

    /// 陌生人不能用没有内容的 TLS 记录拖住事件循环：读到一定的量就断开。
    #[test]
    fn endless_nothing_from_a_stranger() {
        let mut n = Net::new(NetOpts::default()).unwrap();
        let l = n.listen(Kind::Tls, "127.0.0.1:0".parse().unwrap()).unwrap();
        let to = n.local(l).unwrap();
        let (mut s, mut f) = forged(&mut n, to);
        let mut junk = vec![];
        while junk.len() < 2_000_000 {
            f.nothing(&mut junk);
        }
        let h = std::thread::spawn(move || {
            let _ = s.write_all(&junk);
            s // 先不关闭
        });
        let t = now();
        while n.tx.table.iter().count() > 1 {
            n.wait(0.01);
            assert!(now() - t < 3.0, "一直读下去");
        }
        h.join().unwrap();
    }

    /// 通过了认证的一方也不能这样占住一轮；之后的内容照常送达，不需要新的就绪通知。
    #[test]
    fn endless_nothing_from_a_member() {
        let mut n = Net::new(NetOpts::default()).unwrap();
        n.set_stream_keys(vec![[1; 32]]);
        let l = n.listen(Kind::Tls, "127.0.0.1:0".parse().unwrap()).unwrap();
        let to = n.local(l).unwrap();
        let (mut s, mut f) = forged(&mut n, to);
        let (mut q, mut out) = (crate::fifo::Fifo::default(), vec![]);
        let mut lens = crate::keys::open(&[1; 32], 0, &mut q);
        for part in q.data().chunks(200) {
            f.record(23, part, &mut out);
        }
        for i in 1..3 {
            while out.len() < i * 1_000_000 {
                f.nothing(&mut out);
            }
            f.record(23, &[&(100 ^ lens.next()).to_be_bytes()[..], &[i as u8; 100]].concat(), &mut out);
        }
        let h = std::thread::spawn(move || {
            s.write_all(&out).unwrap();
            s
        });
        let (t, mut rounds, mut got) = (now(), 0, vec![]);
        while got.len() < 2 {
            assert!(now() - t < 5.0);
            n.wait(1.0);
            while let Some(b) = n.recv() {
                got.extend(b.pkts.iter_mut().map(|p| p.buf.datagram(p.len as usize).to_vec()));
            }
            rounds += 1;
        }
        assert_eq!(got, [[1; 100], [2; 100]]);
        assert!(rounds >= 20, "{rounds}"); // 每轮不超过两次 48 KB
        h.join().unwrap();
    }

    /// TCP 上探测者看不出认证的结果：少一个字节、不对、对的、对的之后有垃圾，期限都不变，到期都正常关闭，不发重置。
    #[test]
    fn stages_look_alike() {
        let mut n = Net::new(NetOpts::default()).unwrap();
        n.set_stream_keys(vec![[2; 32], [1; 32]]);
        let l = n.listen(Kind::Tcp, "127.0.0.1:0".parse().unwrap()).unwrap();
        let to = n.local(l).unwrap();
        let mut f = crate::fifo::Fifo::default();
        let mut mask = crate::keys::open(&[1; 32], 0, &mut f);
        f.tail(102)[..2].copy_from_slice(&(100 ^ mask.next()).to_be_bytes());
        f.add(102);
        let good = f.data().to_vec();
        let mut bad = good.clone();
        bad[3] ^= 1;
        let long = |head: &[u8]| [head, &[0x5a; 200_000]].concat();
        let probes = [vec![], bad[..49].to_vec(), bad[..50].to_vec(), bad.clone(), good.clone(), long(&bad), long(&good)];
        let mut clients: Vec<TcpStream> = probes.iter().map(|_| TcpStream::connect(to).unwrap()).collect();
        let list = |n: &Net| -> Vec<(SocketAddr, f64)> {
            n.tx.table.iter().filter_map(|(_, s)| if let Sock::Stream(s) = s { Some((s.peer, s.deadline)) } else { None }).collect()
        };
        while list(&n).len() < probes.len() {
            n.wait(0.1);
        }
        let before = list(&n);
        let lens: Vec<usize> = probes.iter().map(Vec::len).collect();
        let h = std::thread::spawn(move || {
            for (c, p) in clients.iter_mut().zip(&probes) {
                c.write_all(p).unwrap();
            }
            clients
        });
        let (mut t, mut got) = (now(), vec![]);
        while now() - t < 0.2 {
            if !h.is_finished() {
                t = now();
            }
            n.wait(0.01);
            while let Some(e) = n.event() {
                got.push(e);
            }
            while n.recv().is_some() {}
        }
        // 对的那两条照样报给上层，其中一条随后因为内容不合法而作废。
        assert!(matches!(got[..], [NetEvent::Accepted { .. }, .., NetEvent::Closed(_)]) && got.len() == 3, "{got:?}");
        assert_eq!(before, list(&n));
        let mut clients = h.join().unwrap();
        for i in 0..n.tx.table.len() {
            if let Some(Sock::Stream(s)) = n.tx.table.nth(i).and_then(|id| n.tx.table.get_mut(id)) {
                s.deadline = now();
            }
        }
        n.due = now();
        n.wait(0.0);
        assert!(list(&n).is_empty());
        for (c, len) in clients.iter_mut().zip(lens) {
            assert!(matches!(c.read(&mut [0]), Ok(0)), "发了 {len} 字节");
        }
    }

    /// 陌生连接满了之后，让位的是占得最多的来源，别人的不受影响，不论先来后到。
    #[cfg(target_os = "linux")] // 别的系统上回环只有一个地址
    #[test]
    fn greedy_source_makes_room() {
        let mut n = Net::new(NetOpts::default()).unwrap();
        n.set_stream_keys(vec![[1; 32]]);
        let l = n.listen(Kind::Tcp, "127.0.0.1:0".parse().unwrap()).unwrap();
        let to = n.local(l).unwrap();
        let mut dial = |ip: &str, count| -> Vec<TcpStream> {
            (0..count)
                .map(|_| {
                    let s = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
                    s.bind(&SocketAddr::new(ip.parse().unwrap(), 0).into()).unwrap();
                    s.connect(&to.into()).unwrap();
                    n.wait(0.0);
                    s.set_nonblocking(true).unwrap();
                    s.into()
                })
                .collect()
        };
        let open = |l: &mut [TcpStream]| l.iter_mut().map(|s| s.read(&mut [0]).is_err()).collect::<Vec<_>>();
        let mut early = dial("127.0.0.2", 3);
        let mut greedy = dial("127.0.0.3", GUESTS + 50);
        let mut late = dial("127.0.0.4", 5);
        let _more = dial("127.0.0.3", 20);
        assert_eq!((open(&mut early), open(&mut late)), (vec![true; 3], vec![true; 5]));
        let left = open(&mut greedy);
        assert!(!left[..50 + 3 + 5 + 20].contains(&true) && left[50 + 3 + 5 + 20..].iter().all(|x| *x), "{left:?}");
        assert_eq!(n.tx.table.iter().count(), 1 + GUESTS);
        // 准许应答的仍然占名额，确认了的才不占。
        let mut f = crate::fifo::Fifo::default();
        crate::keys::open(&[1; 32], 0, &mut f);
        for s in &mut late {
            s.write_all(f.data()).unwrap();
        }
        let mut list = vec![];
        while list.len() < 5 {
            n.wait(0.1);
            while let Some(e) = n.event() {
                let NetEvent::Accepted { sock, .. } = e else { panic!("{e:?}") };
                list.push(sock);
            }
        }
        list.iter().for_each(|s| n.admit(*s, now() + 9.0));
        assert_eq!(guests(&n), GUESTS);
        n.confirm(list[0]);
        assert_eq!(guests(&n), GUESTS - 1);
    }
    #[cfg(target_os = "linux")]
    fn guests(n: &Net) -> usize {
        n.tx.table.iter().filter(|(_, s)| matches!(s, Sock::Stream(s) if s.guest)).count()
    }

    /// 期限到了的陌生人被关掉，没有事件；之后没有期限，wait 不会空转。
    #[test]
    fn deadlines() {
        let mut n = Net::new(NetOpts::default()).unwrap();
        let l = n.listen(Kind::Tcp, "127.0.0.1:0".parse().unwrap()).unwrap();
        let mut s = TcpStream::connect(n.local(l).unwrap()).unwrap();
        while n.tx.table.iter().count() < 2 {
            n.wait(0.1);
        }
        assert!((9.0..30.1).contains(&(n.due - now())));
        let id = n.tx.table.iter().find(|x| x.0 != l).unwrap().0;
        let Some(Sock::Stream(x)) = n.tx.table.get_mut(id) else { panic!() };
        x.deadline = now() + 0.03;
        n.due = x.deadline;
        let (t, mut rounds) = (now(), 0);
        while n.tx.table.get(id).is_some() {
            n.wait(5.0);
            rounds += 1;
        }
        assert!((0.029..1.0).contains(&(now() - t)) && rounds < 4);
        assert!(n.event().is_none() && n.due == f64::INFINITY);
        assert_eq!(s.read(&mut [0]).unwrap(), 0);
    }
}
