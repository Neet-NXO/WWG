//! 一个只够控制台用的 HTTP/1.1 服务：每条连接一个线程，空闲时全部睡在系统调用里，不占处理器。
//! 不支持的东西一律明确拒绝，不去猜对方的意思。

use crate::error::Fail;
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use std::io::{self, BufWriter, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

const HEAD: usize = 32 << 10;
const BODY: usize = 1 << 20;
/// 同时打开的连接，包括正在推送的。
const CONNS: usize = 256;
/// 一条请求从第一个字节到收完，最多这么久。
const REQUEST: Duration = Duration::from_secs(20);
/// 两条请求之间最多空闲这么久。
const IDLE: Duration = Duration::from_secs(75);
const WRITE: Duration = Duration::from_secs(20);

#[derive(Debug, Default)]
pub struct Request {
    pub method: String,
    /// 解码后的各段，不含空段。
    pub path: Vec<String>,
    pub query: Vec<(String, String)>,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// 对方的地址。
    pub from: Option<SocketAddr>,
    pub tls: bool,
}
impl Request {
    /// 名称用小写。重复的头只看第一个。
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|h| h.0 == name).map(|h| h.1.as_str())
    }
    pub fn arg(&self, name: &str) -> Option<&str> {
        self.query.iter().find(|q| q.0 == name).map(|q| q.1.as_str())
    }
    pub fn cookie(&self, name: &str) -> Option<&str> {
        let all = self.headers.iter().filter(|h| h.0 == "cookie").flat_map(|h| h.1.split(';'));
        all.filter_map(|c| c.trim().split_once('=')).find(|c| c.0 == name).map(|c| c.1)
    }
    pub fn ip(&self) -> Option<IpAddr> {
        self.from.map(|a| a.ip().to_canonical())
    }
    /// `Host` 里的主机名，不含端口。
    pub fn host(&self) -> &str {
        let h = self.header("host").unwrap_or("");
        match h.strip_prefix('[').and_then(|r| r.split_once(']')) {
            Some((v6, _)) => v6,
            None => h.rsplit_once(':').map_or(h, |x| x.0),
        }
    }
}

type Stream = Box<dyn FnOnce(&mut Push<'_>) -> io::Result<()> + Send>;
pub enum Body {
    Bytes(Vec<u8>),
    Static(&'static [u8]),
    /// 事件流：连接一直开着，由这个函数往里写。
    Events(Stream),
}
pub struct Response {
    pub code: u16,
    pub kind: &'static str,
    pub headers: Vec<(&'static str, String)>,
    pub body: Body,
}
impl Response {
    pub fn json(code: u16, v: &impl serde::Serialize) -> Response {
        let body = serde_json::to_vec(v).expect("应答总能写成 JSON");
        Response { code, kind: "application/json; charset=UTF-8", headers: vec![], body: Body::Bytes(body) }
    }
    pub fn empty(code: u16) -> Response {
        Response { code, kind: "", headers: vec![], body: Body::Static(b"") }
    }
    pub fn events(f: impl FnOnce(&mut Push<'_>) -> io::Result<()> + Send + 'static) -> Response {
        Response { code: 200, kind: "text/event-stream", headers: vec![], body: Body::Events(Box::new(f)) }
    }
    pub fn with(mut self, name: &'static str, value: impl Into<String>) -> Response {
        self.headers.push((name, value.into()));
        self
    }
}
impl From<Fail> for Response {
    fn from(f: Fail) -> Response {
        let r = Response { code: f.code, kind: "application/json; charset=UTF-8", headers: vec![], body: Body::Bytes(f.body()) };
        match f.retry_after {
            Some(s) => r.with("Retry-After", s.to_string()),
            None => r,
        }
    }
}

/// 事件流的写入端。写失败就是对方走了。
pub struct Push<'a>(&'a mut dyn Write);
impl Push<'_> {
    pub fn send(&mut self, event: &str, data: &impl serde::Serialize) -> io::Result<()> {
        let mut b = format!("event: {event}\ndata: ").into_bytes();
        serde_json::to_writer(&mut b, data)?; // JSON 里没有裸的换行
        b.extend(b"\n\n");
        self.0.write_all(&b)?;
        self.0.flush()
    }
    pub fn ping(&mut self) -> io::Result<()> {
        self.0.write_all(b": ping\n\n")?;
        self.0.flush()
    }
}

pub type Handler = Arc<dyn Fn(Request) -> Response + Send + Sync>;

/// 一条连接，明文或 TLS。
enum Sock {
    Plain(TcpStream),
    Tls(Box<StreamOwned<ServerConnection, TcpStream>>),
}
impl Sock {
    fn tcp(&self) -> &TcpStream {
        match self {
            Sock::Plain(s) => s,
            Sock::Tls(s) => &s.sock,
        }
    }
    /// 告诉对方不会再发了。
    fn finish(&mut self) -> io::Result<()> {
        if let Sock::Tls(s) = self {
            s.conn.send_close_notify();
            s.flush()?;
        }
        self.tcp().shutdown(std::net::Shutdown::Write)
    }
}
impl Read for Sock {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        match self {
            Sock::Plain(s) => s.read(b),
            Sock::Tls(s) => s.read(b),
        }
    }
}
impl Write for Sock {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        match self {
            Sock::Plain(s) => s.write(b),
            Sock::Tls(s) => s.write(b),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self {
            Sock::Plain(s) => s.flush(),
            Sock::Tls(s) => s.flush(),
        }
    }
}
fn shake(config: &Arc<ServerConfig>, mut s: TcpStream) -> io::Result<Sock> {
    let mut c = ServerConnection::new(config.clone()).map_err(io::Error::other)?;
    let begun = Instant::now();
    while c.is_handshaking() {
        if c.wants_write() {
            c.write_tls(&mut s)?;
            continue;
        }
        let left = REQUEST.saturating_sub(begun.elapsed());
        s.set_read_timeout(Some(left.max(Duration::from_millis(1))))?;
        if left.is_zero() || c.read_tls(&mut s)? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if let Err(e) = c.process_new_packets() {
            let _ = c.write_tls(&mut s); // 把出错的原因告诉对方
            return Err(io::Error::other(e));
        }
    }
    Ok(Sock::Tls(Box::new(StreamOwned::new(c, s))))
}
/// 用 http:// 打开了 HTTPS 的端口：请它换成 https://。
fn to_https(req: Request) -> Response {
    let to = format!("https://{}/", req.header("host").unwrap_or(""));
    Response::empty(308).with("Location", to)
}

/// 一直接受连接，不返回。给出 `tls` 时只提供 HTTPS。
pub fn serve(listener: TcpListener, tls: Option<Arc<ServerConfig>>, handler: Handler) -> io::Result<()> {
    let open = Arc::new(AtomicUsize::new(0));
    loop {
        let (s, from) = match listener.accept() {
            Ok(x) => x,
            // 对方已经断开，或者描述符用完：稍等再试，不能让服务就此停掉。
            Err(_) => {
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        if open.load(Ordering::Relaxed) >= CONNS {
            continue;
        }
        open.fetch_add(1, Ordering::Relaxed);
        let slot = Slot(open.clone());
        let (handler, tls) = (handler.clone(), tls.clone());
        let run = move || {
            let _slot = slot;
            let _ = greet(s, from, tls.as_ref(), handler);
        };
        // 起不了线程时，闭包连同计数和套接字一起丢掉。
        let _ = std::thread::Builder::new().name("http".into()).stack_size(512 << 10).spawn(run);
    }
}
struct Slot(Arc<AtomicUsize>);
impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

fn greet(s: TcpStream, from: SocketAddr, tls: Option<&Arc<ServerConfig>>, handler: Handler) -> io::Result<()> {
    s.set_nodelay(true)?;
    s.set_write_timeout(Some(WRITE))?;
    let Some(config) = tls else { return connection(Sock::Plain(s), from, &handler) };
    s.set_read_timeout(Some(REQUEST))?;
    let mut first = [0];
    match s.peek(&mut first)? {
        0 => Ok(()),
        // TLS 握手的第一个字节总是 22。
        _ if first[0] == 22 => connection(shake(config, s)?, from, &handler),
        _ => {
            let handler: Handler = Arc::new(to_https);
            connection(Sock::Plain(s), from, &handler)
        }
    }
}
fn connection(mut s: Sock, from: SocketAddr, handler: &Handler) -> io::Result<()> {
    let mut buf = vec![];
    loop {
        let (mut req, keep) = match read(&mut s, &mut buf) {
            Ok(Some(x)) => x,
            Ok(None) => return Ok(()),
            Err(Broken::Io(e)) => return Err(e),
            Err(Broken::Bad(f)) => {
                write(&mut s, f.into(), false, false)?;
                // 对方可能还在发，直接关掉会让它收不到上面的应答。
                s.finish()?;
                s.tcp().set_read_timeout(Some(Duration::from_secs(1)))?;
                let mut left = [0; 4096];
                for _ in 0..64 {
                    if s.read(&mut left)? == 0 {
                        break;
                    }
                }
                return Ok(());
            }
        };
        req.from = Some(from);
        req.tls = matches!(s, Sock::Tls(_));
        let head = req.method == "HEAD";
        if head {
            req.method = "GET".into();
        }
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handler(req)));
        let r = r.unwrap_or_else(|_| Fail::internal("控制器内部出错，详情见日志。").into());
        let stream = matches!(r.body, Body::Events(_));
        write(&mut s, r, keep && !stream, head)?;
        if !keep || stream {
            return s.finish();
        }
    }
}

#[derive(Debug)]
enum Broken {
    Io(io::Error),
    Bad(Fail),
}
impl From<io::Error> for Broken {
    fn from(e: io::Error) -> Self {
        Broken::Io(e)
    }
}
fn bad(code: u16, m: &str) -> Broken {
    Broken::Bad(Fail::new(code, m))
}

/// 读一条请求，并说明之后连接能否继续用。对方正常关闭时返回 None。`buf` 里可能留有下一条请求的开头。
fn read(s: &mut Sock, buf: &mut Vec<u8>) -> Result<Option<(Request, bool)>, Broken> {
    let mut begun = (!buf.is_empty()).then(Instant::now);
    let mut more = |s: &mut Sock, buf: &mut Vec<u8>| -> io::Result<usize> {
        // 总时限，而不是每次读的时限：一次只发一个字节也拖不住线程。
        let left = begun.map_or(IDLE, |t| REQUEST.saturating_sub(t.elapsed()));
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        s.tcp().set_read_timeout(Some(left))?;
        let mut b = [0; 8192];
        let n = s.read(&mut b)?;
        buf.extend_from_slice(&b[..n]);
        begun.get_or_insert_with(Instant::now);
        Ok(n)
    };
    let (mut req, keep, head, len) = loop {
        if let Some(x) = parse(buf)? {
            break x;
        }
        if buf.len() > HEAD {
            return Err(bad(431, "请求头太长。"));
        }
        if more(s, buf)? == 0 {
            return Ok(None);
        }
    };
    if len > 0 && buf.len() == head && req.header("expect").is_some_and(|e| e.eq_ignore_ascii_case("100-continue")) {
        s.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
    }
    while buf.len() < head + len {
        if more(s, buf)? == 0 {
            return Ok(None);
        }
    }
    req.body = buf[head..head + len].to_vec();
    buf.drain(..head + len);
    Ok(Some((req, keep)))
}

/// 返回请求、能否保持连接、头的长度、正文的长度。头还没收全时返回 None。
fn parse(buf: &[u8]) -> Result<Option<(Request, bool, usize, usize)>, Broken> {
    let mut space = [httparse::EMPTY_HEADER; 64];
    let mut p = httparse::Request::new(&mut space);
    let head = match p.parse(buf) {
        Ok(httparse::Status::Complete(n)) => n,
        Ok(httparse::Status::Partial) => return Ok(None),
        Err(httparse::Error::TooManyHeaders) => return Err(bad(431, "请求头太多。")),
        Err(_) => return Err(bad(400, "不是合法的 HTTP 请求。")),
    };
    let mut req = Request { method: p.method.unwrap_or("").into(), ..Default::default() };
    for h in p.headers.iter() {
        let v = std::str::from_utf8(h.value).map_err(|_| bad(400, "请求头里有无法识别的字符。"))?;
        req.headers.push((h.name.to_ascii_lowercase(), v.trim().into()));
    }
    let same = |name: &str| req.headers.iter().filter(|h| h.0 == name).count();
    if req.header("transfer-encoding").is_some() {
        return Err(bad(411, "请求要带 Content-Length，不支持分块传输。"));
    }
    if same("content-length") > 1 || same("host") > 1 {
        return Err(bad(400, "请求头重复。"));
    }
    let len = match req.header("content-length") {
        None => 0,
        Some(v) if !v.is_empty() && v.len() < 12 && v.bytes().all(|c| c.is_ascii_digit()) => v.parse().unwrap_or(usize::MAX),
        Some(_) => return Err(bad(400, "Content-Length 不是数字。")),
    };
    if len > BODY {
        return Err(bad(413, "请求内容超过 1 MB。"));
    }
    let target = p.path.unwrap_or("");
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    if !path.starts_with('/') {
        return Err(bad(400, "请求的地址应以 / 开头。"));
    }
    let path: Option<Vec<_>> = path.split('/').filter(|x| !x.is_empty()).map(|x| decode(x, false)).collect();
    req.path = path.ok_or_else(|| bad(400, "请求的地址无法识别。"))?;
    for q in query.split('&').filter(|q| !q.is_empty()) {
        let (k, v) = q.split_once('=').unwrap_or((q, ""));
        let pair = decode(k, true).zip(decode(v, true));
        req.query.push(pair.ok_or_else(|| bad(400, "请求的参数无法识别。"))?);
    }
    let close = |v: &str| v.split(',').any(|x| x.trim().eq_ignore_ascii_case("close"));
    let keep = p.version == Some(1) && !req.header("connection").is_some_and(close);
    Ok(Some((req, keep, head, len)))
}

/// 百分号解码。参数里的加号是空格，路径里的不是。
fn decode(s: &str, plus: bool) -> Option<String> {
    let (b, mut out, mut i) = (s.as_bytes(), vec![], 0);
    while i < b.len() {
        match b[i] {
            b'%' => {
                let h = b.get(i + 1..i + 3).filter(|h| h.iter().all(u8::is_ascii_hexdigit))?;
                out.push(u8::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok()?);
                i += 2;
            }
            b'+' if plus => out.push(b' '),
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8(out).ok().filter(|s| !s.contains('\0'))
}

fn reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        304 => "Not Modified",
        302 => "Found",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        411 => "Length Required",
        412 => "Precondition Failed",
        413 => "Content Too Large",
        415 => "Unsupported Media Type",
        421 => "Misdirected Request",
        422 => "Unprocessable Content",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    }
}

fn write(s: &mut Sock, r: Response, keep: bool, head: bool) -> io::Result<()> {
    let mut w = BufWriter::with_capacity(16 << 10, s);
    write!(w, "HTTP/1.1 {} {}\r\n", r.code, reason(r.code))?;
    if !r.kind.is_empty() {
        write!(w, "Content-Type: {}\r\n", r.kind)?;
    }
    let bytes: &[u8] = match &r.body {
        Body::Bytes(b) => b,
        Body::Static(b) => b,
        Body::Events(_) => b"",
    };
    let stream = matches!(r.body, Body::Events(_));
    if !stream && r.code != 204 && r.code != 304 {
        write!(w, "Content-Length: {}\r\n", bytes.len())?;
    }
    if stream {
        // nginx 默认会把应答攒起来再发，事件流要它关掉。
        w.write_all(b"X-Accel-Buffering: no\r\n")?;
    }
    if !r.headers.iter().any(|h| h.0 == "Cache-Control") {
        w.write_all(b"Cache-Control: no-store\r\n")?;
    }
    for (k, v) in &r.headers {
        write!(w, "{k}: {v}\r\n")?;
    }
    w.write_all(b"X-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\n")?;
    w.write_all(if keep { b"\r\n" } else { b"Connection: close\r\n\r\n" })?;
    if !head {
        w.write_all(bytes)?;
    }
    w.flush()?;
    match r.body {
        Body::Events(f) if !head => f(&mut Push(&mut w)),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(s: &str) -> Request {
        parse(s.as_bytes()).unwrap().unwrap().0
    }
    fn code(s: &str) -> u16 {
        match parse(s.as_bytes()) {
            Err(Broken::Bad(f)) => f.code,
            x => panic!("{x:?}"),
        }
    }

    #[test]
    fn requests() {
        let r = one("GET /api//peers/a%2Fb+c?name=x+y%26&z HTTP/1.1\r\nHost: [::1]:80\r\nCookie: a=1; wwg=t=2\r\n\r\n");
        assert_eq!(r.path, ["api", "peers", "a/b+c"]);
        assert_eq!((r.arg("name"), r.arg("z"), r.arg("w")), (Some("x y&"), Some(""), None));
        assert_eq!((r.cookie("wwg"), r.cookie("a"), r.host()), (Some("t=2"), Some("1"), "::1"));
        assert_eq!(one("GET / HTTP/1.1\r\nHost: wwg.lan\r\n\r\n").host(), "wwg.lan");
        assert!(parse(b"GET / HTTP/1.1\r\nHo").unwrap().is_none());
        for (bad, want) in [
            ("GET http://x/ HTTP/1.1\r\n\r\n", 400),
            ("GET /%zz HTTP/1.1\r\n\r\n", 400),
            ("GET /%00 HTTP/1.1\r\n\r\n", 400),
            ("GET /%ff HTTP/1.1\r\n\r\n", 400),
            ("POST / HTTP/1.1\r\nContent-Length: +5\r\n\r\n", 400),
            ("POST / HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n", 400),
            ("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n", 411),
            ("POST / HTTP/1.1\r\nContent-Length: 99999999\r\n\r\n", 413),
            ("\0\0\0\0", 400),
        ] {
            assert_eq!(code(bad), want, "{bad:?}");
        }
    }

    #[test]
    fn over_the_wire() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = l.local_addr().unwrap();
        let handler: Handler = Arc::new(|r: Request| match r.path.first().map(String::as_str) {
            Some("events") => Response::events(|p| {
                p.send("tick", &1)?;
                p.ping()
            }),
            Some("panic") => panic!("故意的"),
            _ => Response::json(200, &(r.method, r.body.len())),
        });
        std::thread::spawn(move || serve(l, None, handler));
        let talk = |text: &str| {
            let mut s = TcpStream::connect(at).unwrap();
            s.write_all(text.as_bytes()).unwrap();
            let mut out = String::new();
            s.read_to_string(&mut out).unwrap();
            out
        };
        // 一条连接上的两条请求，第二条要求关闭。
        let out = talk("POST /a HTTP/1.1\r\nContent-Length: 3\r\n\r\nabcHEAD / HTTP/1.1\r\nConnection: close\r\n\r\n");
        assert_eq!(out.matches("HTTP/1.1 200 OK").count(), 2, "{out}");
        assert!(out.contains("[\"POST\",3]HTTP/1.1") && out.ends_with("Connection: close\r\n\r\n"), "{out}");
        let out = talk("GET /events HTTP/1.1\r\n\r\n");
        assert!(out.ends_with("event: tick\ndata: 1\n\n: ping\n\n") && !out.contains("Content-Length"), "{out}");
        assert!(talk("GET /panic HTTP/1.1\r\nConnection: close\r\n\r\n").starts_with("HTTP/1.1 500"));
        assert!(talk("nonsense\r\n\r\n").starts_with("HTTP/1.1 400"));
    }

    #[test]
    fn https() {
        use rustls::crypto::aws_lc_rs::default_provider;
        let made = rcgen::generate_simple_self_signed(["wwg.test".to_string()]).unwrap();
        let (cert, key) = (made.cert.der().clone(), made.signing_key.serialize_der().try_into().unwrap());
        let builder = ServerConfig::builder_with_provider(default_provider().into()).with_safe_default_protocol_versions().unwrap();
        let config = builder.with_no_client_auth().with_single_cert(vec![cert.clone()], key).unwrap();
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = l.local_addr().unwrap();
        std::thread::spawn(move || serve(l, Some(config.into()), Arc::new(|r: Request| Response::json(200, &r.tls))));

        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert).unwrap();
        let builder = rustls::ClientConfig::builder_with_provider(default_provider().into()).with_safe_default_protocol_versions().unwrap();
        let config = builder.with_root_certificates(roots).with_no_client_auth();
        let c = rustls::ClientConnection::new(Arc::new(config), "wwg.test".try_into().unwrap()).unwrap();
        let mut s = StreamOwned::new(c, TcpStream::connect(at).unwrap());
        s.write_all(b"GET / HTTP/1.1\r\nConnection: close\r\n\r\n").unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap(); // 没有好好结束的话，这里会报错
        assert!(out.starts_with("HTTP/1.1 200") && out.ends_with("true"), "{out}");
        // 明文打开时转到 https。
        let mut s = TcpStream::connect(at).unwrap();
        s.write_all(b"GET /x HTTP/1.1\r\nHost: wwg.test:8443\r\nConnection: close\r\n\r\n").unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        assert!(out.starts_with("HTTP/1.1 308") && out.contains("Location: https://wwg.test:8443/\r\n"), "{out}");
    }
}
