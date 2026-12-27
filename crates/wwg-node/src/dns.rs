//! 出口代成员解析域名。用全局出口的成员把全部查询发到出口的隧道地址，出口交给自己系统使用的 DNS 服务器：
//! 解析和随后的连接从同一个地方出去，本地网络看不到查询，得到的也是适合出口所在地的结果。
//!
//! UDP 查询在解密之后直接截下，不经过出口的系统，它的防火墙、已经占用 53 端口的服务都不妨碍。
//! TCP 只用来取一个包放不下的应答，很少用到，照常监听；端口被占用时由占用它的服务回答。
use crate::logs::log;
use crate::names::{self, Book, CNAME, Record};
use std::collections::{HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use wwg_base::{Prefix, random_below};
use wwg_carrier::Waker;
use wwg_crypto::NodeId;
use wwg_proto::ip;

const PORT: u16 = 53;
/// 每个服务器等多久，总共试几次。查询的一方通常等 5 秒。
const WAIT: Duration = Duration::from_millis(1800);
const TRIES: usize = 3;
/// 没有回应的服务器，这么久之内排在最后。
const SHUN: Duration = Duration::from_secs(120);
/// 同时进行的查询：总数、每个成员的，以及用多少个线程。多出来的不回答，对方会重发。
const MOST: usize = 256;
const EACH: usize = 64;
const THREADS: usize = 48;
/// 同时接受的 TCP 连接。
const STREAMS: usize = 16;
const IDLE: Duration = Duration::from_secs(10);
const STACK: usize = 128 << 10;
const REFUSED: u8 = 5;

/// 一个查询。
#[derive(Clone, Debug)]
struct Query {
    msg: Vec<u8>,
    /// 问题部分到哪里为止。
    end: usize,
    /// 对方能收多大的 UDP 应答。
    size: usize,
    edns: bool,
}
impl Query {
    fn parse(m: &[u8]) -> Option<Query> {
        let word = |at: usize| Some(u16::from_be_bytes(*m.get(at..)?.first_chunk()?));
        // 只处理普通的查询：不是应答，操作码为 0，恰好一个问题，没有应答和授权部分。
        if m.get(2)? & 0xF8 != 0 || (word(4)?, word(6)?, word(8)?) != (1, 0, 0) {
            return None;
        }
        let end = name(m, 12)? + 4;
        let (mut at, mut size, mut edns) = (end, 512, false);
        for _ in 0..word(10)? {
            let next = name(m, at)?;
            // EDNS：类型 41，类别字段写的是对方能收多大。
            if word(next)? == 41 {
                (size, edns) = (word(next + 2)?.max(512) as usize, true);
            }
            at = next + 10 + word(next + 8)? as usize;
        }
        // 传送整个区域的请求要用好几条消息回答，成员用不着。
        (at <= m.len() && !matches!(word(end - 4)?, 251 | 252)).then(|| Query { msg: m.into(), end, size, edns })
    }
    /// 问的是哪个域名（小写）、什么类型。带有奇怪字符的域名为空。
    fn question(&self) -> Option<(String, u16)> {
        Some((names::dotted(&self.msg, 12)?.0, u16::from_be_bytes([self.msg[self.end - 4], self.msg[self.end - 3]])))
    }
    /// 本机自己要问的。
    fn make(name: &str, kind: u16) -> Option<Query> {
        let m = [&[0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1][..], &names::encode(name), &kind.to_be_bytes(), &[0, 1, 0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0]].concat();
        Query::parse(&m)
    }
    /// 除编号和字母大小写以外的全部内容。相同的查询只问一次：几个成员同时打开同一个网站很常见；
    /// 两个出口互相指向对方时，也不会没完没了地转来转去。
    fn key(&self) -> Vec<u8> {
        [&self.msg[2..12], &self.msg[12..self.end].to_ascii_lowercase(), &self.msg[self.end..]].concat()
    }
    /// 服务器发来的是不是这个查询的应答。
    fn answered(&self, id: [u8; 2], r: &[u8]) -> bool {
        r.len() >= self.end && r[..2] == id && r[2] & 0x80 != 0 && r[4..6] == [0, 1] && r[12..self.end].eq_ignore_ascii_case(&self.msg[12..self.end])
    }
    /// 换上对方自己的编号和写法；没有得到应答时说明失败，超过 max 时请对方改用 TCP。
    fn reply(&self, r: Option<&[u8]>, max: usize) -> Vec<u8> {
        let mut out = match r {
            Some(r) if r.len() <= max => r.to_vec(),
            _ => {
                let mut b = self.msg[..self.end].to_vec();
                let flags = match r {
                    Some(r) => [r[2] | 2, r[3]],
                    None => [0x80 | b[2] & 1, 0x82],
                };
                b[2..4].copy_from_slice(&flags);
                b[6..12].fill(0);
                b
            }
        };
        out[..2].copy_from_slice(&self.msg[..2]);
        out[12..self.end].copy_from_slice(&self.msg[12..self.end]);
        out
    }
    /// 别名的前几步加上最后一步问来的结果 r，合成一个应答。
    fn chained(&self, head: &[Record], r: &[u8]) -> Vec<u8> {
        let kind = self.question().map_or(0, |q| q.1);
        let rest = names::records(r).into_iter().filter(|x| x.kind == kind || x.kind == CNAME);
        self.compose(r[3] & 15, &head.iter().cloned().chain(rest).collect::<Vec<_>>())
    }
    fn compose(&self, code: u8, list: &[Record]) -> Vec<u8> {
        names::compose(&self.msg, self.end, self.edns, code, list)
    }
    /// 换一个随机编号，发给服务器用。
    fn fresh(&self) -> ([u8; 2], Vec<u8>) {
        let (id, mut m) = ((random_below(1 << 16) as u16).to_be_bytes(), self.msg.clone());
        m[..2].copy_from_slice(&id);
        (id, m)
    }
}
/// 跳过 at 处的域名，返回之后的位置。查询里没有必要用压缩指针，不接受。
fn name(m: &[u8], at: usize) -> Option<usize> {
    let mut i = at;
    loop {
        match *m.get(i)? {
            0 => return Some(i + 1),
            n if n < 64 && i - at < 255 => i += n as usize + 1,
            _ => return None,
        }
    }
}

/// 要发回给某个成员的一个 UDP 包。
pub struct Answer {
    pub node: NodeId,
    pub from: SocketAddr,
    pub to: SocketAddr,
    pub data: Vec<u8>,
    /// 问的域名。
    pub name: String,
    /// 本机在问经别的成员才能到达的域名：那一项的编号。把包交出去之前要先设好路由。
    pub far: Option<String>,
    /// 有线程在等，丢掉它就是告诉那边已经处理完了。
    pub done: Option<Sender<()>>,
}
/// to 的端口为 0 时，应答不必交给谁，只是为了知道结果。
struct Asker {
    query: Query,
    node: NodeId,
    from: SocketAddr,
    to: SocketAddr,
    max: usize,
    /// 别名指到了外面：已经知道的几步，问的是最后一步。
    head: Vec<Record>,
    /// 实际去问的域名。
    name: String,
    far: Option<String>,
}
impl Asker {
    fn answer(self, r: Option<&[u8]>) -> Answer {
        let whole = r.filter(|_| !self.head.is_empty()).map(|r| self.query.chained(&self.head, r));
        let data = self.query.reply(whole.as_deref().or(r), self.max);
        Answer { node: self.node, from: self.to, to: self.from, data, name: self.name, far: self.far, done: None }
    }
}
struct Job {
    key: Vec<u8>,
    query: Query,
    to: To,
}
/// 问谁。
#[derive(Clone, Debug)]
enum To {
    /// 系统使用的服务器，去掉本程序自己。
    System(Option<IpAddr>),
    These(Vec<SocketAddr>),
}
#[derive(Default)]
struct State {
    /// 正在问的，以及都有谁在等。
    asked: HashMap<Vec<u8>, Vec<Asker>>,
    queue: VecDeque<Job>,
    threads: usize,
}
struct Shared {
    state: Mutex<State>,
    out: Sender<Answer>,
    waker: Waker,
    servers: Servers,
}
/// 向谁查询。
struct Servers {
    /// 给出系统使用的服务器，测试时换成别的。参数为真时不要转交查询的本地服务，要它背后的。
    list: Box<dyn Fn(bool) -> Vec<SocketAddr> + Send + Sync>,
    /// 没有回应的，和发现的时刻。过 SHUN 才再把它排在前面，免得每次查询都先等它超时。
    down: Mutex<Vec<(SocketAddr, Instant)>>,
}
impl Servers {
    fn new(list: impl Fn(bool) -> Vec<SocketAddr> + Send + Sync + 'static) -> Servers {
        Servers { list: Box::new(list), down: Default::default() }
    }
    fn down(&self) -> MutexGuard<'_, Vec<(SocketAddr, Instant)>> {
        self.down.lock().unwrap_or_else(PoisonError::into_inner)
    }
    fn get(&self, to: &To) -> Vec<SocketAddr> {
        let mut list = match to {
            To::System(own) => (self.list)(own.is_some()).into_iter().filter(|a| Some(a.ip()) != *own).collect(),
            To::These(v) => v.clone(),
        };
        let mut down = self.down();
        down.retain(|d| d.1.elapsed() < SHUN);
        list.sort_by_key(|a| down.iter().any(|d| d.0 == *a));
        list
    }
    fn note(&self, at: SocketAddr, up: bool) {
        let mut down = self.down();
        down.retain(|d| d.0 != at);
        if !up && down.len() < 64 {
            down.push((at, Instant::now()));
        }
    }
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
    fn work(&self) {
        loop {
            let job = {
                let mut s = self.lock();
                let Some(job) = s.queue.pop_front() else {
                    s.threads -= 1;
                    return;
                };
                job
            };
            let r = ask(&job.query, &job.to, &self.servers, over_udp);
            for a in self.lock().asked.remove(&job.key).unwrap_or_default() {
                let _ = self.out.send(a.answer(r.as_deref()));
            }
            self.waker.wake();
        }
    }
}

/// 依次问各个服务器。报告失败或拒绝的，再问问下一个。
fn ask(q: &Query, to: &To, servers: &Servers, how: impl Fn(&Query, SocketAddr) -> io::Result<Vec<u8>>) -> Option<Vec<u8>> {
    let (list, mut last) = (servers.get(to), None);
    for (i, to) in list.iter().cycle().take(TRIES.max(list.len())).enumerate() {
        if i >= list.len() && last.is_some() {
            break;
        }
        let r = how(q, *to);
        servers.note(*to, r.is_ok());
        match r {
            Ok(r) if !matches!(r[3] & 15, 2 | 5) => return Some(r),
            Ok(r) => last = Some(r),
            Err(e) => trace!("DNS 服务器 {to}：{e}"),
        }
    }
    last
}
fn over_udp(q: &Query, to: SocketAddr) -> io::Result<Vec<u8>> {
    let any: IpAddr = if to.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
    let s = UdpSocket::bind((any, 0))?;
    s.connect(to)?; // 只收它发来的
    let (id, m) = q.fresh();
    s.send(&m)?;
    let (end, mut b) = (Instant::now() + WAIT, [0; 4096]);
    loop {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        s.set_read_timeout(Some(left))?;
        match s.recv(&mut b) {
            Ok(n) if q.answered(id, &b[..n]) => return Ok(b[..n].into()),
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}
fn over_tcp(q: &Query, to: SocketAddr) -> io::Result<Vec<u8>> {
    let mut s = TcpStream::connect_timeout(&to, WAIT)?;
    s.set_read_timeout(Some(WAIT))?;
    s.set_write_timeout(Some(WAIT))?;
    let (id, m) = q.fresh();
    put(&mut s, &m)?;
    let r = take(&mut s)?;
    if q.answered(id, &r) { Ok(r) } else { Err(io::ErrorKind::InvalidData.into()) }
}
fn put(s: &mut TcpStream, m: &[u8]) -> io::Result<()> {
    s.write_all(&[&(m.len() as u16).to_be_bytes(), m].concat())
}
fn take(s: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut n = [0; 2];
    s.read_exact(&mut n)?;
    let mut b = vec![0; u16::from_be_bytes(n) as usize];
    s.read_exact(&mut b)?;
    Ok(b)
}

/// 正在监听的一个地址。
struct Door {
    at: SocketAddr,
    shut: Arc<AtomicBool>,
}
impl Drop for Door {
    fn drop(&mut self) {
        self.shut.store(true, Relaxed);
        // 让 accept 返回。连的是本机的地址，立即就有结果。
        let _ = TcpStream::connect_timeout(&self.at, Duration::from_millis(100));
    }
}

pub struct Dns {
    shared: Arc<Shared>,
    answers: Receiver<Answer>,
    doors: Vec<Door>,
    /// 只回答从隧道来的 TCP 连接。
    pool: Pool,
    /// 替本机自己解析时用的，和接受 TCP 连接的端口。
    book: Arc<Mutex<Arc<Book>>>,
    desk: Option<(Door, Pool)>,
}
type Pool = Arc<Mutex<Vec<Prefix>>>;
/// 由查询给出应答，可以等。
type Work = Arc<dyn Fn(&Query) -> Vec<u8> + Send + Sync>;
fn hold<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}
impl Dns {
    /// list 给出系统使用的服务器，见 [`servers`]。
    pub fn new(waker: Waker, list: impl Fn(bool) -> Vec<SocketAddr> + Send + Sync + 'static) -> Dns {
        Dns::with(waker, Servers::new(list))
    }
    fn with(waker: Waker, servers: Servers) -> Dns {
        let (out, answers) = channel();
        let shared = Arc::new(Shared { state: Default::default(), out, waker, servers });
        Dns { shared, answers, doors: vec![], pool: Default::default(), book: Default::default(), desk: None }
    }
    /// 成员 node 发来的一个包，已经核对过是发到本机隧道地址 53 端口的 UDP。may 说明能不能替它解析这个域名。
    pub fn ask(&self, node: NodeId, pkt: &[u8], may: impl Fn(&str) -> bool) {
        let Some(a) = asker(node, pkt) else { return };
        if a.query.question().is_some_and(|q| !may(&q.0)) {
            let data = a.query.reply(Some(&a.query.compose(REFUSED, &[])), a.max);
            let _ = self.shared.out.send(Answer { node, from: a.to, to: a.from, data, name: String::new(), far: None, done: None });
            return;
        }
        let query = a.query.clone();
        self.start(a, query, To::System(None), EACH);
    }
    /// 本机的程序发来的一个查询。me 是本机的编号，应答里会带上。
    pub fn ask_book(&self, me: NodeId, pkt: &[u8]) {
        let Some(mut a) = asker(me, pkt) else { return };
        let book = hold(&self.book).clone();
        match find(&a.query, &book) {
            Plan::Here(data) => {
                let data = a.query.reply(Some(&data), a.max);
                let _ = self.shared.out.send(Answer { node: me, from: a.to, to: a.from, data, name: String::new(), far: None, done: None });
            }
            Plan::Ask { query, to, head, far } => {
                (a.head, a.far) = (head, far);
                a.name = query.question().map(|q| q.0).unwrap_or_default();
                self.start(a, query, to, MOST);
            }
        }
    }
    /// 再问一次经别的成员才能到达的域名，好让那边记得它的地址。结果同样从 next 取，to 的端口为 0。
    pub fn renew(&self, me: NodeId, id: &str, name: &str, kind: u16, to: &[SocketAddr]) {
        let Some(query) = Query::make(name, kind) else { return };
        let none = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0));
        let a = Asker { query: query.clone(), node: me, from: none, to: none, max: 4096, head: vec![], name: name.into(), far: Some(id.into()) };
        self.start(a, query, To::These(to.to_vec()), MOST);
    }
    fn start(&self, new: Asker, query: Query, to: To, most: usize) {
        let key = [&query.key()[..], format!("{to:?}").as_bytes(), &[new.head.is_empty() as u8]].concat();
        let node = new.node;
        let mut s = self.shared.lock();
        if s.asked.values().flatten().filter(|a| a.node == node).count() >= most {
            return;
        }
        if let Some(list) = s.asked.get_mut(&key) {
            // 等不及重发的，仍然只答一次。
            let same = |a: &Asker| (a.node, a.from, &a.query.msg[..2]) == (node, new.from, &new.query.msg[..2]);
            if !list.iter().any(same) {
                list.push(new);
            }
            return;
        }
        if s.asked.len() >= MOST {
            return;
        }
        if s.threads < THREADS {
            let shared = self.shared.clone();
            match std::thread::Builder::new().name("dns".into()).stack_size(STACK).spawn(move || shared.work()) {
                Ok(_) => s.threads += 1,
                Err(_) if s.threads == 0 => return,
                Err(_) => {}
            }
        }
        s.asked.insert(key.clone(), vec![new]);
        s.queue.push_back(Job { key, query, to });
    }
    pub fn next(&self) -> Option<Answer> {
        self.answers.try_recv().ok()
    }
    /// 不再在这些地址以外监听。应当在地址从网卡上删掉之前调用。
    pub fn keep(&mut self, at: &[IpAddr]) {
        self.doors.retain(|d| at.contains(&d.at.ip()));
    }
    /// 不再替本机自己解析，除非用的还是这个地址。与 keep 一样，要在地址从网卡上删掉之前调用。
    pub fn leave(&mut self, own: Option<IpAddr>) {
        if self.desk.as_ref().is_some_and(|d| Some(d.0.at.ip()) != own) {
            self.desk = None;
        }
    }
    /// 替本机自己解析。own 是本机的隧道地址，在上面另开一个端口接受 TCP 查询，返回端口号，没有开成时为 0。
    pub fn desk(&mut self, me: NodeId, own: IpAddr, book: Book) -> u16 {
        self.leave(Some(own));
        let Some(at) = book.at else { return 0 };
        if **hold(&self.book) != book {
            *hold(&self.book) = Arc::new(book);
        }
        if self.desk.is_none() {
            let (pool, book, shared) = (Pool::default(), self.book.clone(), self.shared.clone());
            let work = move |q: &Query| {
                let book = hold(&book).clone();
                let max = u16::MAX as usize;
                let (query, to, head, far) = match find(q, &book) {
                    Plan::Here(r) => return q.reply(Some(&r), max),
                    Plan::Ask { query, to, head, far } => (query, to, head, far),
                };
                // 转发的成员只按 UDP 查询核对域名。
                let r = if far.is_some() { ask(&query, &to, &shared.servers, over_udp) } else { ask(&query, &to, &shared.servers, over_tcp) };
                if let (Some(_), Some(r), Some((name, _))) = (&far, &r, query.question()) {
                    let (done, wait) = channel();
                    let none = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0));
                    let _ = shared.out.send(Answer { node: me, from: none, to: none, data: r.clone(), name, far, done: Some(done) });
                    shared.waker.wake();
                    let _ = wait.recv_timeout(Duration::from_secs(1));
                }
                let r = if head.is_empty() { r } else { r.map(|r| q.chained(&head, &r)) };
                q.reply(r.as_deref(), max)
            };
            self.desk = open((own, 0).into(), &pool, Arc::new(work)).map(|d| (d, pool));
        }
        self.desk.as_ref().map_or(0, |(door, pool)| {
            *hold(pool) = vec![Prefix::host(at)];
            door.at.port()
        })
    }
    /// 在这些地址上接受 TCP 连接，只回答来自 pool 的。
    pub fn listen(&mut self, at: &[IpAddr], pool: Vec<Prefix>) {
        self.keep(at);
        *hold(&self.pool) = pool;
        for a in at {
            if self.doors.iter().any(|d| d.at.ip() == *a) {
                continue;
            }
            let shared = self.shared.clone();
            let work = move |q: &Query| q.reply(ask(q, &To::System(None), &shared.servers, over_tcp).as_deref(), u16::MAX as usize);
            self.doors.extend(open((*a, PORT).into(), &self.pool, Arc::new(work)));
        }
    }
}
fn asker(node: NodeId, pkt: &[u8]) -> Option<Asker> {
    let i = ip::parse(pkt)?;
    let ((from, to), body) = (i.ports(pkt)?, pkt.get(i.l4 + 8..i.len)?);
    let query = Query::parse(body)?;
    let max = query.size.min(crate::chan::MTU - if i.dst.is_ipv4() { 28 } else { 48 });
    let name = query.question().map(|q| q.0).unwrap_or_default();
    Some(Asker { query, node, from: (i.src, from).into(), to: (i.dst, to).into(), max, head: vec![], name, far: None })
}
enum Plan {
    Here(Vec<u8>),
    /// head 是别名的前几步，far 是经别的成员才能到达的那一项。
    Ask {
        query: Query,
        to: To,
        head: Vec<Record>,
        far: Option<String>,
    },
}
fn find(q: &Query, book: &Book) -> Plan {
    use names::Answer::*;
    let to = |a| match a {
        Far(id, list) => (To::These(list), Some(id)),
        Ask(list) if !list.is_empty() => (To::These(list), None),
        _ => (To::System(book.at), None),
    };
    let (query, to, head) = match q.question().map(|(name, kind)| (book.find(&name, kind), kind)) {
        None => (Some(q.clone()), to(Ask(book.rest.clone())), vec![]),
        Some((Here(code, list), _)) => return Plan::Here(q.compose(code, &list)),
        Some((Chase(head, next, a), kind)) => (Query::make(&next, kind), to(*a), head),
        Some((a, _)) => (Some(q.clone()), to(a), vec![]),
    };
    let Some(query) = query else { return Plan::Here(q.compose(2, &[])) };
    Plan::Ask { query, to: to.0, head, far: to.1 }
}

/// 在一个地址上接受 TCP 查询。
fn open(at: SocketAddr, pool: &Pool, work: Work) -> Option<Door> {
    let l = TcpListener::bind(at).map_err(|e| trace!("没有在 {at} 接受 TCP 查询：{e}")).ok()?;
    let (at, shut, pool) = (l.local_addr().ok()?, Arc::new(AtomicBool::new(false)), pool.clone());
    let stop = shut.clone();
    match std::thread::Builder::new().name("dns-tcp".into()).stack_size(STACK).spawn(move || accept(&l, &stop, &pool, &work)) {
        Ok(_) => Some(Door { at, shut }),
        Err(e) => {
            log(&format!("启动 DNS 线程失败：{e}"));
            None
        }
    }
}

fn accept(l: &TcpListener, stop: &AtomicBool, pool: &Mutex<Vec<Prefix>>, work: &Work) {
    let busy = Arc::new(AtomicUsize::new(0));
    loop {
        let c = l.accept();
        if stop.load(Relaxed) {
            return;
        }
        let Ok((s, from)) = c else {
            // 多半是描述符用完了，稍等再试，免得空转。
            std::thread::sleep(Duration::from_millis(200));
            continue;
        };
        if !hold(pool).iter().any(|p| p.contains(from.ip())) || busy.load(Relaxed) >= STREAMS {
            continue;
        }
        busy.fetch_add(1, Relaxed);
        let (work, mine) = (work.clone(), busy.clone());
        let run = move || {
            let _ = serve(s, &work);
            mine.fetch_sub(1, Relaxed);
        };
        if std::thread::Builder::new().name("dns-conn".into()).stack_size(STACK).spawn(run).is_err() {
            busy.fetch_sub(1, Relaxed);
        }
    }
}
fn serve(mut s: TcpStream, work: &Work) -> io::Result<()> {
    s.set_read_timeout(Some(IDLE))?;
    s.set_write_timeout(Some(IDLE))?;
    // 一个连接上可以问几次，但不能一直占着。
    for _ in 0..32 {
        let Some(q) = Query::parse(&take(&mut s)?) else { break };
        put(&mut s, &work(&q))?;
    }
    Ok(())
}

/// 本机系统使用的 DNS 服务器。每次都重新读：换网络时它会变。
/// systemd-resolved 会按域名把查询交还给本程序，beyond 为真时跳过它，直接用它背后的服务器。
pub fn servers(beyond: bool) -> Vec<SocketAddr> {
    let read = |p: &str| listed(&std::fs::read_to_string(p).unwrap_or_default());
    let list = read("/etc/resolv.conf");
    let stub = |a: &SocketAddr| a.ip() == IpAddr::from(Ipv4Addr::new(127, 0, 0, 53));
    if beyond && list.iter().any(stub) { read("/run/systemd/resolve/resolv.conf") } else { list }
}
fn listed(conf: &str) -> Vec<SocketAddr> {
    let words = conf.lines().map(|l| l.split_ascii_whitespace().collect::<Vec<_>>());
    let mut out: Vec<SocketAddr> = words
        .filter(|w| w.first() == Some(&"nameserver"))
        // 链路本地地址带着网卡名，要请系统换成编号；是域名的不要，免得解析它时又转回来。
        .filter_map(|w| w.get(1).copied().filter(|a| a.split('%').next().is_some_and(|a| a.parse::<IpAddr>().is_ok())))
        .filter_map(|a| (a, PORT).to_socket_addrs().ok()?.next())
        .take(TRIES)
        .collect();
    if out.is_empty() {
        out.push((Ipv4Addr::LOCALHOST, PORT).into()); // 与系统的约定一致
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn label(s: &str) -> Vec<u8> {
        s.split('.').flat_map(|l| [&[l.len() as u8], l.as_bytes()].concat()).chain([0]).collect()
    }
    fn query(id: u16, host: &str, edns: Option<u16>) -> Vec<u8> {
        let mut m = [&id.to_be_bytes()[..], &[1, 0, 0, 1, 0, 0, 0, 0, 0, edns.is_some() as u8], &label(host), &[0, 1, 0, 1]].concat();
        if let Some(n) = edns {
            m.extend([&[0, 0, 41][..], &n.to_be_bytes(), &[0, 0, 0, 0, 0, 0]].concat());
        }
        m
    }
    fn node(n: u8) -> NodeId {
        NodeId([n; 32])
    }
    fn packet(port: u16, m: &[u8]) -> Vec<u8> {
        ip::datagram(([100, 64, 0, 1], port).into(), ([100, 64, 0, 9], 53).into(), m).unwrap().to_vec()
    }
    fn next(d: &Dns) -> Answer {
        d.answers.recv_timeout(Duration::from_secs(9)).expect("没有应答")
    }
    /// 一个 DNS 服务器：work 由查询给出应答，返回空就不回答。
    fn server(work: impl Fn(&[u8]) -> Vec<u8> + Send + 'static) -> SocketAddr {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        let at = s.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut b = [0; 1500];
            while let Ok((n, from)) = s.recv_from(&mut b) {
                let r = work(&b[..n]);
                if !r.is_empty() {
                    s.send_to(&r, from).unwrap();
                }
            }
        });
        at
    }
    fn forward(list: Vec<SocketAddr>) -> (Dns, wwg_carrier::Net) {
        let net = wwg_carrier::Net::new(Default::default()).unwrap();
        (Dns::with(net.waker(), Servers::new(move |_| list.clone())), net)
    }
    /// 原样返回，另加 extra 字节的内容。
    fn echo(q: &[u8], extra: usize) -> Vec<u8> {
        let mut r = q.to_vec();
        (r[2], r[3], r[7]) = (0x81, 0x80, 1);
        r.extend(vec![7; extra]);
        r
    }

    #[test]
    fn queries_are_read_strictly() {
        let q = Query::parse(&query(7, "www.Example.com", None)).unwrap();
        assert_eq!((q.end, q.size), (q.msg.len(), 512));
        assert_eq!(Query::parse(&query(7, "a.b", Some(1232))).unwrap().size, 1232);
        assert_eq!(Query::parse(&query(7, "a.b", Some(100))).unwrap().size, 512);
        // 只差编号和大小写的是同一个查询；要求的内容不同就不是。
        assert_eq!(q.key(), Query::parse(&query(9, "WWW.example.COM", None)).unwrap().key());
        assert_ne!(q.key(), Query::parse(&query(7, "www.example.com", Some(1232))).unwrap().key());
        let good = query(1, "www.example.com", Some(1232));
        for n in 0..good.len() {
            assert!(Query::parse(&good[..n]).is_none(), "{n}");
        }
        let change = |at: usize, x: u8| Query::parse(&[&good[..at], &[x], &good[at + 1..]].concat());
        // 应答、别的操作、两个问题、压缩指针、传送整个区域。
        assert!(change(2, 0x81).is_none() && change(2, 0x28).is_none() && change(5, 2).is_none() && change(12, 0xC0).is_none());
        assert!(change(good.len() - 11 - 3, 252).is_none());
        let mut rng = wwg_base::Rng(5);
        for _ in 0..20_000 {
            let mut m = good.clone();
            for _ in 0..1 + rng.below(4) {
                let at = rng.below(m.len() as u64) as usize;
                m[at] = rng.next() as u8;
            }
            if let Some(q) = Query::parse(&m) {
                q.reply(None, 512);
                q.reply(Some(&echo(&m, 600)), 512);
            }
        }
    }

    #[test]
    fn everyone_gets_an_answer_of_their_own() {
        let count = Arc::new(AtomicUsize::new(0));
        let n = count.clone();
        let at = server(move |q| {
            n.fetch_add(1, Relaxed);
            std::thread::sleep(Duration::from_millis(200));
            echo(q, 4)
        });
        let (d, _net) = forward(vec![at]);
        let asked = [query(1, "www.example.com", None), query(2, "WWW.example.com", None)];
        d.ask(node(1), &packet(1111, &asked[0]), |_| true);
        d.ask(node(2), &packet(2222, &asked[1]), |_| true);
        d.ask(node(2), &packet(2222, &asked[1]), |_| true); // 重发的
        let mut got = [next(&d), next(&d)];
        got.sort_by_key(|a| a.to.port());
        for (i, a) in got.iter().enumerate() {
            assert_eq!((a.node, a.to, a.from), (node(i as u8 + 1), ([100, 64, 0, 1], 1111 * (i as u16 + 1)).into(), ([100, 64, 0, 9], 53).into()));
            assert_eq!(a.data, echo(&asked[i], 4));
        }
        assert_eq!(count.load(Relaxed), 1);
        assert!(d.next().is_none() && d.shared.lock().asked.is_empty());
    }

    #[test]
    fn big_answers_failures_and_the_next_server() {
        // 不监听的端口：先占住再放开。
        let closed = UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        // 答非所问的不算数，等到正确的为止；报告失败的，改问下一个。
        let lies = server(|q| [&[q[0] ^ 1], &echo(q, 0)[1..]].concat());
        let fails = server(|q| {
            let mut r = echo(q, 0);
            r[3] = 0x82;
            r
        });
        let good = server(|q| echo(q, 900));
        let ask = |list: Vec<SocketAddr>, edns| {
            let (d, _net) = forward(list);
            d.ask(node(1), &packet(1, &query(5, "a.example", edns)), |_| true);
            next(&d).data
        };
        assert_eq!(ask(vec![closed, good], Some(1232)), echo(&query(5, "a.example", Some(1232)), 900));
        assert_eq!(ask(vec![fails, lies, good], Some(4096)).len(), echo(&query(5, "a.example", Some(1232)), 900).len());
        // 对方收不了这么大的：标上“截断”，对方会改用 TCP。
        let r = ask(vec![good], None);
        assert_eq!((r.len(), r[2] & 2, &r[4..12]), (query(5, "a.example", None).len(), 2, &[0, 1, 0, 0, 0, 0, 0, 0][..]));
        let r = ask(vec![closed], None);
        assert_eq!((&r[..2], r[2] & 0x80, r[3] & 15), (&[0, 5][..], 0x80, 2));
        assert_eq!(ask(vec![fails], None)[3] & 15, 2);
    }

    /// 没有回应的服务器只耽误第一次。
    #[test]
    fn a_silent_server_is_put_last() {
        let (quiet, good) = (server(|_| vec![]), server(|q| echo(q, 1)));
        let (d, _net) = forward(vec![quiet, good]);
        let mut took = [0; 3].map(|_| {
            let start = Instant::now();
            d.ask(node(1), &packet(1, &query(5, "a.example", None)), |_| true);
            assert_eq!(next(&d).data, echo(&query(5, "a.example", None), 1));
            start.elapsed()
        });
        assert!(took[0] >= WAIT);
        took[0] = Duration::ZERO;
        assert!(took.iter().all(|t| *t < WAIT / 2), "{took:?}");
        // 换了一批服务器，或者它又有了回应，就不再记着。
        d.shared.servers.note(quiet, true);
        assert_eq!(d.shared.servers.get(&To::System(None)), [quiet, good]);
    }

    #[test]
    fn limits_hold() {
        let quiet = server(|_| vec![]);
        let (d, _net) = forward(vec![quiet]);
        for i in 0..2000u16 {
            d.ask(node((i / 200) as u8), &packet(i, &query(i, &format!("h{i}.example"), None)), |_| true);
        }
        let s = d.shared.lock();
        assert_eq!((s.asked.len(), s.threads), (MOST, THREADS));
        assert!((0..10).all(|n| s.asked.values().flatten().filter(|a| a.node == node(n)).count() <= EACH));
    }

    #[test]
    fn over_streams() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = l.local_addr().unwrap();
        std::thread::spawn(move || {
            while let Ok((mut s, _)) = l.accept() {
                let q = take(&mut s).unwrap();
                put(&mut s, &echo(&q, 5000)).unwrap();
            }
        });
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let door = l.local_addr().unwrap();
        let list = Servers::new(move |_| vec![at]);
        let work: Work = Arc::new(move |q| q.reply(ask(q, &To::System(None), &list, over_tcp).as_deref(), 65_535));
        std::thread::spawn(move || serve(l.accept().unwrap().0, &work));
        let mut c = TcpStream::connect(door).unwrap();
        for id in [3, 4] {
            let q = query(id, "big.example", None);
            put(&mut c, &q).unwrap();
            assert_eq!(take(&mut c).unwrap(), echo(&q, 5000));
        }
        put(&mut c, b"garbage").unwrap();
        assert!(take(&mut c).is_err());
    }

    #[test]
    fn system_servers() {
        let conf = "# 注释\nsearch lan\nnameserver 192.168.1.1\nnameserver\t2606:4700:4700::1111 # 备用\nnameserver dns.example\noptions edns0\n";
        assert_eq!(listed(conf), ["192.168.1.1:53".parse().unwrap(), "[2606:4700:4700::1111]:53".parse::<SocketAddr>().unwrap()]);
        assert_eq!(listed("nameserver fe80::1%lo\n").len(), 1);
        assert_eq!(listed(""), ["127.0.0.1:53".parse().unwrap()]);
    }
}
