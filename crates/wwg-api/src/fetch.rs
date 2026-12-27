//! 向外部发请求的最小 HTTP 客户端：不跟随转向，总时长和应答大小都有上限。

use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

const TOTAL: Duration = Duration::from_secs(12);
const CONNECT: Duration = Duration::from_secs(4);
/// 下载大文件时，这么久没有新内容就放弃。
const STALL: Duration = Duration::from_secs(20);
const MOST: u64 = 1 << 20;

#[derive(Debug, PartialEq)]
struct Url<'a> {
    tls: bool,
    host: &'a str,
    port: u16,
    path: &'a str,
}
fn split(url: &str) -> Option<Url<'_>> {
    let (tls, rest) = if let Some(r) = url.strip_prefix("https://") { (true, r) } else { (false, url.strip_prefix("http://")?) };
    if url.bytes().any(|b| !b.is_ascii_graphic() || b"\"\\<>`#".contains(&b)) {
        return None;
    }
    let at = rest.find(['/', '?']).unwrap_or(rest.len());
    let (place, path) = rest.split_at(at);
    let (host, port) = match place.strip_prefix('[') {
        Some(v6) => {
            let (h, p) = v6.split_once(']')?;
            (h, p.strip_prefix(':').or(p.is_empty().then_some(""))?)
        }
        None => place.split_once(':').unwrap_or((place, "")),
    };
    let port = if port.is_empty() { if tls { 443 } else { 80 } } else { port.parse().ok()? };
    (!host.is_empty() && !host.contains('@')).then_some(Url { tls, host, port, path })
}
/// 同一个地方：协议、主机和端口都相同。
pub fn same_place(a: &str, b: &str) -> bool {
    matches!((split(a), split(b)), (Some(a), Some(b)) if (a.tls, a.host, a.port) == (b.tls, b.host, b.port))
}
pub fn valid(url: &str) -> bool {
    split(url).is_some()
}
/// 只许 HTTPS；发给本机的可以是明文。
pub fn safe(url: &str) -> bool {
    split(url).is_some_and(|u| u.tls || u.host == "localhost" || u.host.parse::<IpAddr>().is_ok_and(|a| a.is_loopback()))
}

/// 优先用系统的根证书，管理员装进去的自建 CA 也就有效；没有时用自带的一份。
fn roots() -> RootCertStore {
    let mut r = RootCertStore::empty();
    for f in ["/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/ca-bundle.pem", "/etc/ssl/cert.pem"] {
        if let Ok(all) = CertificateDer::pem_file_iter(f) {
            r.add_parsable_certificates(all.flatten());
        }
        if !r.is_empty() {
            return r;
        }
    }
    RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() }
}

/// 每次读写前按剩下的时间设超时，对方一点一点地发也拖不过总时长。
pub struct Timed(TcpStream, Instant);
impl Timed {
    fn left(&self) -> io::Result<Duration> {
        let d = self.1.saturating_duration_since(Instant::now());
        if d.is_zero() { Err(io::ErrorKind::TimedOut.into()) } else { Ok(d.min(STALL)) }
    }
}
impl Read for Timed {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        self.0.set_read_timeout(Some(self.left()?))?;
        self.0.read(b)
    }
}
impl Write for Timed {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.0.set_write_timeout(Some(self.left()?))?;
        self.0.write(b)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

/// `form` 不为空时用 POST 发送，否则是 GET。`auth` 是 Authorization 头。返回状态码和内容。
pub fn call(url: &str, auth: Option<&str>, form: Option<&str>) -> Result<(u16, Vec<u8>), String> {
    let (code, body) = send(url, auth, form, TOTAL)?;
    let mut b = vec![];
    body.take(MOST + 1).read_to_end(&mut b).map_err(|e| show(url, &e))?;
    if b.len() as u64 > MOST { Err(format!("{} 的应答太长", host(url))) } else { Ok((code, b)) }
}
/// 读应答途中的错误，写给人看。
pub fn show(url: &str, e: &io::Error) -> String {
    trouble(host(url), e)
}
pub fn trouble(host: &str, e: &io::Error) -> String {
    match e.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => format!("{host} 太久没有应答"),
        _ => format!("连不上 {host}：{e}"),
    }
}
fn host(url: &str) -> &str {
    split(url).map_or(url, |u| u.host)
}

/// 发出请求，收到应答的头就返回，内容由调用者读。从现在起一共不超过 `total`。
pub fn send(url: &str, auth: Option<&str>, form: Option<&str>, total: Duration) -> Result<(u16, Body<impl BufRead + use<>>), String> {
    let u = split(url).ok_or_else(|| format!("网址不对：{url}"))?;
    let mut q = head(&u, if form.is_some() { "POST" } else { "GET" });
    q += "Accept: application/json, */*;q=0.5\r\nConnection: close\r\n";
    if let Some(a) = auth {
        q += &format!("Authorization: {a}\r\n");
    }
    if let Some(f) = form {
        q += &format!("Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n", f.len());
    }
    q += "\r\n";
    q += form.unwrap_or("");
    let s = Timed::connect(u.host, u.port, Instant::now() + total)?;
    let mut s: Box<dyn Talk> = if u.tls { Box::new(secure(u.host, s)?) } else { Box::new(s) };
    s.write_all(q.as_bytes()).and_then(|()| s.flush()).map_err(|e| show(url, &e))?;
    receive(BufReader::with_capacity(16 << 10, s)).map(|a| (a.code, a.body)).map_err(|e| show(url, &e))
}
/// 请求的第一行和各种请求都有的头。
fn head(u: &Url, method: &str) -> String {
    let slash = if u.path.starts_with('/') { "" } else { "/" };
    format!("{method} {slash}{} HTTP/1.1\r\nHost: {}\r\nUser-Agent: wwg\r\n", u.path, u.place())
}
impl Url<'_> {
    /// Host 头的值。
    fn place(&self) -> String {
        let host = if self.host.contains(':') { format!("[{}]", self.host) } else { self.host.to_string() };
        if self.port == if self.tls { 443 } else { 80 } { host } else { format!("{host}:{}", self.port) }
    }
}
impl Timed {
    pub fn connect(host: &str, port: u16, until: Instant) -> Result<Timed, String> {
        let mut last = io::Error::other("没有查到地址");
        for a in (host, port).to_socket_addrs().map_err(|e| trouble(host, &e))? {
            match TcpStream::connect_timeout(&a, CONNECT.min(until.saturating_duration_since(Instant::now()).max(Duration::from_millis(1)))) {
                Ok(s) => {
                    let _ = s.set_nodelay(true);
                    return Ok(Timed(s, until));
                }
                Err(e) => last = e,
            }
        }
        Err(trouble(host, &last))
    }
    /// 同一条连接的另一个把手，期限相同。
    pub fn twin(&self) -> io::Result<Timed> {
        Ok(Timed(self.0.try_clone()?, self.1))
    }
    pub fn local(&self) -> io::Result<IpAddr> {
        Ok(self.0.local_addr()?.ip())
    }
}
pub fn secure(host: &str, s: Timed) -> Result<StreamOwned<ClientConnection, Timed>, String> {
    let b = ClientConfig::builder_with_provider(default_provider().into()).with_safe_default_protocol_versions().expect("默认的版本总能用");
    let config = b.with_root_certificates(roots()).with_no_client_auth();
    let name = ServerName::try_from(host.to_string()).map_err(|_| format!("域名不对：{host}"))?;
    let c = ClientConnection::new(Arc::new(config), name).map_err(|e| e.to_string())?;
    Ok(StreamOwned::new(c, s))
}

/// 向同一个地方接连发请求时，一条连接用到底。
#[derive(Default)]
pub struct Line(Option<(String, BufReader<Box<dyn Talk>>)>);
impl Line {
    /// 返回状态码和内容的开头。连接是上次留下的、对方已经关了时，重新连一次。
    pub fn send(&mut self, method: &str, url: &str, headers: &[(String, String)], body: &[u8]) -> Result<(u16, Vec<u8>), String> {
        let u = split(url).ok_or_else(|| format!("网址不对：{url}"))?;
        let mut q = head(&u, method);
        headers.iter().for_each(|(k, v)| q += &format!("{k}: {v}\r\n"));
        q += &format!("Content-Length: {}\r\n\r\n", body.len());
        let q = [q.as_bytes(), body].concat();
        let (at, until) = (format!("{} {} {}", u.tls, u.host, u.port), Instant::now() + TOTAL);
        if let Some((_, mut r)) = self.0.take().filter(|l| l.0 == at) {
            r.get_mut().until(until);
            if let Ok((code, b, keep)) = exchange(&mut r, &q) {
                self.0 = keep.then_some((at, r));
                return Ok((code, b));
            }
        }
        let s = Timed::connect(u.host, u.port, until)?;
        let s: Box<dyn Talk> = if u.tls { Box::new(secure(u.host, s)?) } else { Box::new(s) };
        let mut r = BufReader::with_capacity(4 << 10, s);
        let (code, b, keep) = exchange(&mut r, &q).map_err(|e| show(url, &e))?;
        self.0 = keep.then_some((at, r));
        Ok((code, b))
    }
}
fn exchange(r: &mut BufReader<Box<dyn Talk>>, q: &[u8]) -> io::Result<(u16, Vec<u8>, bool)> {
    r.get_mut().write_all(q)?;
    r.get_mut().flush()?;
    let a = receive(&mut *r)?;
    let mut b = vec![];
    let n = a.body.take(SHORT + 1).read_to_end(&mut b)?;
    Ok((a.code, b, a.keep && n as u64 <= SHORT))
}
/// 只关心成没成的应答，最多读这么多。
const SHORT: u64 = 256 << 10;

trait Talk: Read + Write + Send {
    /// 下一个请求的期限。
    fn until(&mut self, t: Instant);
}
impl Talk for Timed {
    fn until(&mut self, t: Instant) {
        self.1 = t;
    }
}
impl Talk for StreamOwned<ClientConnection, Timed> {
    fn until(&mut self, t: Instant) {
        self.sock.1 = t;
    }
}

fn bad(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why)
}
/// 读一行，连同换行。太长算错。
fn line(r: &mut impl BufRead, out: &mut Vec<u8>, most: usize) -> io::Result<()> {
    let n = r.by_ref().take((most - out.len().min(most)) as u64).read_until(b'\n', out)?;
    if n > 0 && out.last() == Some(&b'\n') { Ok(()) } else { Err(bad("应答不合格式")) }
}
struct Answer<R> {
    code: u16,
    body: Body<R>,
    /// 读完内容以后，连接还能再用。
    keep: bool,
}
fn receive<R: BufRead>(mut r: R) -> io::Result<Answer<R>> {
    let mut b = vec![];
    loop {
        let from = b.len();
        line(&mut r, &mut b, 32 << 10)?;
        if matches!(b[from..], [b'\n'] | [b'\r', b'\n']) {
            break;
        }
    }
    let mut hs = [httparse::EMPTY_HEADER; 64];
    let mut p = httparse::Response::new(&mut hs);
    let whole = p.parse(&b).is_ok_and(|s| s.is_complete());
    let head = |name: &str| p.headers.iter().find(|h| h.name.eq_ignore_ascii_case(name)).and_then(|h| std::str::from_utf8(h.value).ok()).map(str::trim);
    let left = if head("transfer-encoding").is_some_and(|t| t.eq_ignore_ascii_case("chunked")) {
        Left::Chunk(None)
    } else {
        match head("content-length") {
            Some(n) => Left::Sized(n.parse().map_err(|_| bad("应答不合格式"))?),
            None => Left::Open,
        }
    };
    // 这几种应答没有内容，不看长度。
    let left = if matches!(p.code, Some(204 | 304)) { Left::Sized(0) } else { left };
    let close = head("connection").is_some_and(|c| c.eq_ignore_ascii_case("close"));
    let keep = !close && p.version == Some(1) && !matches!(left, Left::Open);
    p.code.filter(|_| whole).map(|code| Answer { code, body: Body { r, left }, keep }).ok_or_else(|| bad("应答不合格式"))
}

enum Left {
    Sized(u64),
    /// 这一块还剩多少；还没读过块头时为空。
    Chunk(Option<u64>),
    /// 没有写长度，读到对方正常结束为止。
    Open,
}
/// 应答的内容。没有收完整就断开的算错。
pub struct Body<R> {
    r: R,
    left: Left,
}
impl<R> Body<R> {
    pub fn len(&self) -> Option<u64> {
        if let Left::Sized(n) = self.left { Some(n) } else { None }
    }
}
impl<R: BufRead> Read for Body<R> {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        if let Left::Chunk(left @ (None | Some(0))) = &mut self.left {
            if left.is_some() {
                line(&mut self.r, &mut vec![], 2)?;
            }
            let mut head = vec![];
            line(&mut self.r, &mut head, 1 << 10)?;
            let n = std::str::from_utf8(&head).ok().and_then(|h| u64::from_str_radix(h.split(';').next()?.trim(), 16).ok());
            match n.ok_or_else(|| bad("应答不合格式"))? {
                0 => {
                    // 读完最后的空行，下一个应答才从头开始。
                    let mut end = vec![];
                    while !matches!(end[..], [b'\n'] | [b'\r', b'\n']) {
                        end.clear();
                        line(&mut self.r, &mut end, 8 << 10)?;
                    }
                    self.left = Left::Sized(0);
                }
                n => *left = Some(n),
            }
        }
        let (Left::Sized(left) | Left::Chunk(Some(left))) = &mut self.left else { return self.r.read(b) };
        let most = b.len().min(usize::try_from(*left).unwrap_or(usize::MAX));
        if most == 0 {
            return Ok(0);
        }
        let n = self.r.read(&mut b[..most])?;
        *left -= n as u64;
        if n == 0 { Err(io::ErrorKind::UnexpectedEof.into()) } else { Ok(n) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        let u = |tls, host, port, path| Some(Url { tls, host, port, path });
        assert_eq!(split("https://a.example"), u(true, "a.example", 443, ""));
        assert_eq!(split("https://a.example:8443/x?y=1"), u(true, "a.example", 8443, "/x?y=1"));
        assert_eq!(split("http://[::1]:80?q"), u(false, "::1", 80, "?q"));
        for bad in ["", "ftp://a", "https://", "https://a b", "https://a\r\nX: 1", "https://a:99999", "https://[::1", "https://u@a", "https://[::1]x"] {
            assert_eq!(split(bad), None, "{bad:?}");
        }
        assert!(safe("https://a") && safe("http://127.0.0.1:1/") && safe("http://localhost") && safe("http://[::1]"));
        assert!(!safe("http://a.example") && !safe("http://192.0.2.1") && !safe("http://127.0.0.1.example"));
    }
    #[test]
    fn answers() {
        let get = |s: &str| {
            let mut a = receive(s.as_bytes()).ok()?;
            let mut b = vec![];
            a.body.read_to_end(&mut b).ok()?;
            Some((a.code, String::from_utf8(b).unwrap()))
        };
        let ok = |s: &str| get(s).map(|(c, b)| format!("{c} {b}"));
        assert_eq!(ok("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nabc").as_deref(), Some("200 ab"));
        assert_eq!(ok("HTTP/1.1 400 Bad\r\nTransfer-Encoding: chunked\r\n\r\n3;x=1\r\nabc\r\n1\r\nd\r\n0\r\n\r\n").as_deref(), Some("400 abcd"));
        assert_eq!(ok("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n").as_deref(), Some("200 "));
        assert_eq!(ok("HTTP/1.0 200 OK\r\n\r\nabc").as_deref(), Some("200 abc"));
        // 同一条连接上接连两个应答
        let mut two =
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n0\r\nX: 1\r\n\r\nHTTP/1.1 204 No\r\n\r\nHTTP/1.1 200 OK\r\n\r\nabc".as_bytes();
        let mut next = || {
            let mut a = receive(&mut two).unwrap();
            let mut b = String::new();
            a.body.read_to_string(&mut b).unwrap();
            (a.code, b, a.keep)
        };
        assert_eq!([next(), next(), next()], [(200, "a".into(), true), (204, "".into(), true), (200, "abc".into(), false)]);
        for bad in [
            "",
            "HTTP/1.1 200 OK\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nabc",
            "HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\nabc",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nff\r\nabc",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nabc\r\n0\r\n\r\n",
            "nonsense\r\n\r\n",
        ] {
            assert_eq!(ok(bad), None, "{bad:?}");
        }
    }
}
