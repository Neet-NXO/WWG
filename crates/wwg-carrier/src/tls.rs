//! TLS 承载的配置。TLS 只提供外观，身份和保密都由内层会话保证。
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error, RootCertStore, ServerConfig, SignatureScheme};
use std::io;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

/// 不校验证书，只供内层自带认证的连接使用。
#[derive(Debug)]
struct Anyone(Arc<CryptoProvider>);
impl ServerCertVerifier for Anyone {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

pub fn client(verify: bool) -> Arc<ClientConfig> {
    let provider = Arc::new(aws_lc_rs::default_provider());
    let b = ClientConfig::builder_with_provider(provider.clone()).with_safe_default_protocol_versions().expect("内置的算法与版本相符");
    let b = if verify {
        b.with_root_certificates(RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() })
    } else {
        b.dangerous().with_custom_certificate_verifier(Arc::new(Anyone(provider)))
    };
    let mut c = b.with_no_client_auth();
    c.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()]; // 与浏览器相同
    Arc::new(c)
}

/// 只接受 http/1.1：探测者选它之后，得到的应答才与协商结果相符。
pub fn server(cert: Option<&(PathBuf, PathBuf)>) -> io::Result<Arc<ServerConfig>> {
    let (chain, key) = match cert {
        Some((c, k)) => {
            let bad = |p: &PathBuf, e| io::Error::other(format!("读取 {} 失败：{e}", p.display()));
            let chain = CertificateDer::pem_file_iter(c).and_then(Iterator::collect).map_err(|e| bad(c, e))?;
            (chain, PrivateKeyDer::from_pem_file(k).map_err(|e| bad(k, e))?)
        }
        None => certificate(&[]).map_err(io::Error::other)?,
    };
    let mut c = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .and_then(|b| b.with_no_client_auth().with_single_cert(chain, key))
        .map_err(|e| io::Error::other(format!("证书不可用：{e}")))?;
    c.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(c))
}

/// 新的自签名证书和私钥，都在返回的一段 PEM 里；`NetOpts::cert` 的两个路径可以是同一个文件。
///
/// 只应生成一次，存在别人读不到的地方，以后一直用它：每次启动都换证书的网站很少见。
/// names 是对外的域名或地址，第一个最常用，不能写进证书的略过。扫描者仍能看出是自签名的，有真证书时应当用真的。
pub fn self_signed(names: &[String]) -> io::Result<String> {
    let (chain, key) = certificate(names).map_err(io::Error::other)?;
    Ok(pem("PRIVATE KEY", key.secret_der()) + &pem("CERTIFICATE", &chain[0]))
}
pub fn pem(label: &str, der: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = format!("-----BEGIN {label}-----\n");
    for line in der.chunks(48) {
        for c in line.chunks(3) {
            let v = (0..3).fold(0, |v, i| v << 8 | *c.get(i).unwrap_or(&0) as usize);
            s.extend((0..4).map(|i| if i <= c.len() { T[v >> (18 - 6 * i) & 63] as char } else { '=' }));
        }
        s.push('\n');
    }
    s + &format!("-----END {label}-----\n")
}

/// 与 openssl req -x509 -subj /CN=名字 -addext subjectAltName=… 所做的相同，扩展的内容和次序也一样。
/// 没有名字时用 openssl 的默认主体，这样的证书到处都是。
fn certificate(names: &[String]) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), rcgen::Error> {
    use rcgen::{CustomExtension, DnType, DnValue};
    let mut p = rcgen::CertificateParams::default();
    p.distinguished_name = rcgen::DistinguishedName::new();
    let names: Vec<&String> = names.iter().filter(|n| n.is_ascii() && (1..=64).contains(&n.len())).collect();
    if let Some(n) = names.first() {
        p.distinguished_name.push(DnType::CommonName, n.as_str());
    } else {
        p.distinguished_name.push(DnType::CountryName, DnValue::PrintableString("AU".try_into()?));
        p.distinguished_name.push(DnType::StateOrProvinceName, "Some-State");
        p.distinguished_name.push(DnType::OrganizationName, "Internet Widgits Pty Ltd");
    }
    // 起始时刻提前一些，看不出服务是何时装好的。
    let from = (wwg_base::unix_ms() / 1000).saturating_sub(wwg_base::random_below(30 * 86400));
    let days = [1095, 1825, 3650][wwg_base::random_below(3) as usize];
    p.not_before = rcgen::date_time_ymd(1970, 1, 1) + Duration::from_secs(from);
    p.not_after = p.not_before + Duration::from_secs(days * 86400);
    // rcgen 默认由公钥算出序列号，谁都能验算。
    let mut serial = [0; 20];
    wwg_base::random(&mut serial);
    serial[0] &= 0x7f;
    p.serial_number = Some(serial.to_vec().into());
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let id = sha1(key.public_key_raw());
    let mut limits = CustomExtension::from_oid_content(&[2, 5, 29, 19], vec![0x30, 3, 1, 1, 0xff]); // CA:TRUE
    limits.set_criticality(true);
    p.custom_extensions = vec![
        CustomExtension::from_oid_content(&[2, 5, 29, 14], der(4, &id)),
        CustomExtension::from_oid_content(&[2, 5, 29, 35], der(0x30, &der(0x80, &id))),
        limits,
    ];
    if !names.is_empty() {
        let list = names.iter().map(|n| match n.parse() {
            Ok(IpAddr::V4(a)) => der(0x87, &a.octets()),
            Ok(IpAddr::V6(a)) => der(0x87, &a.octets()),
            Err(_) => der(0x82, n.as_bytes()),
        });
        p.custom_extensions.push(CustomExtension::from_oid_content(&[2, 5, 29, 17], der(0x30, &list.collect::<Vec<_>>().concat())));
    }
    let cert = p.self_signed(&key)?;
    Ok((vec![cert.der().clone()], PrivateKeyDer::Pkcs8(key.serialize_der().into())))
}
/// 一个 DER 元素。
fn der(tag: u8, body: &[u8]) -> Vec<u8> {
    let n = body.len();
    let head = match n {
        0..128 => vec![tag, n as u8],
        128..256 => vec![tag, 0x81, n as u8],
        _ => vec![tag, 0x82, (n >> 8) as u8, n as u8],
    };
    [&head, body].concat()
}
/// 只用来算证书里的公钥标识：各种工具都用 SHA-1，换成别的反而显眼。
fn sha1(data: &[u8]) -> [u8; 20] {
    let mut m = [data, &[0x80]].concat();
    m.resize((m.len() + 8).next_multiple_of(64) - 8, 0);
    m.extend((data.len() as u64 * 8).to_be_bytes());
    let mut h: [u32; 5] = [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476, 0xc3d2_e1f0];
    for block in m.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for i in 0..80 {
            w[i] = match block.as_chunks::<4>().0.get(i) {
                Some(b) => u32::from_be_bytes(*b),
                None => (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1),
            };
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, w) in w.iter().enumerate() {
            let (f, k) = match i {
                0..20 => (b & c | !b & d, 0x5a82_7999),
                20..40 => (b ^ c ^ d, 0x6ed9_eba1),
                40..60 => (b & c | b & d | c & d, 0x8f1b_bcdc),
                _ => (b ^ c ^ d, 0xca62_c1d6),
            };
            let t = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(*w);
            (a, b, c, d, e) = (t, a, b.rotate_left(30), c, d);
        }
        h = [h[0].wrapping_add(a), h[1].wrapping_add(b), h[2].wrapping_add(c), h[3].wrapping_add(d), h[4].wrapping_add(e)];
    }
    std::array::from_fn(|i| h[i / 4].to_be_bytes()[i % 4])
}

/// 没有指定名字时按 IP 地址连接，这时不发送 SNI。浏览器发的名字总是小写。
pub fn name(sni: &str, ip: IpAddr) -> io::Result<ServerName<'static>> {
    if sni.is_empty() {
        return Ok(ServerName::IpAddress(ip.into()));
    }
    ServerName::try_from(sni.to_ascii_lowercase()).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, format!("不是合法的域名：{sni}")))
}

/// 1970-01-01 之后的天数换算成年月日。算法见 Howard Hinnant 的 civil_from_days。
pub fn date(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let (era, doe) = (z / 146_097, z % 146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + (m <= 2) as u64, m, doy - (153 * mp + 2) / 5 + 1)
}

pub fn head_complete(b: &[u8]) -> bool {
    b.windows(4).any(|w| w == b"\r\n\r\n") || b.windows(2).any(|w| w == b"\n\n")
}
/// 对请求头的判断：None 表示合法但还不完整，否则是应答的状态码，0 为不应答，直接关闭。
///
/// 与 hyper 1.13 的判断相同（40 万个随机改动过的请求逐一对比过），解析请求行和网址用的就是它用的库：它不报产品名，又是 rustls 最常见的搭档，与 TLS 这一层对得上。
/// 差别只在请求头的总长：这里到 8 KB 为止，是它允许设的最小值，它默认约 400 KB。
pub fn judge(b: &[u8]) -> Option<u16> {
    if b.is_empty() {
        return None;
    }
    let start = b.iter().position(|c| !matches!(c, b'\r' | b'\n')).unwrap_or(0);
    let bad = if b[start..].starts_with(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n") { 0 } else { 400 };
    let mut headers = [httparse::EMPTY_HEADER; 100];
    let mut r = httparse::Request::new(&mut headers);
    match r.parse(b) {
        Ok(httparse::Status::Partial) => return None,
        Ok(httparse::Status::Complete(_)) => {}
        Err(httparse::Error::TooManyHeaders) => return Some(431),
        Err(_) => return Some(bad),
    }
    if r.path.is_none_or(|p| http::Uri::try_from(p).is_err()) {
        return Some(400);
    }
    // 正文的长度要说得清楚。
    let (mut length, mut chunked) = (None, None);
    for h in r.headers.iter() {
        if h.name.eq_ignore_ascii_case("transfer-encoding") {
            if r.version == Some(0) {
                return Some(400);
            }
            let last = h.value.rsplit(|c| *c == b',').next().unwrap_or(&[]);
            let text = h.value.iter().all(|c| matches!(c, 0x20..0x7f | b'\t'));
            chunked = Some(text && last.trim_ascii().eq_ignore_ascii_case(b"chunked"));
        } else if h.name.eq_ignore_ascii_case("content-length") && chunked.is_none() {
            let digits = !h.value.is_empty() && h.value.iter().all(u8::is_ascii_digit);
            let Some(n) = str::from_utf8(h.value).ok().filter(|_| digits).and_then(|n| n.parse::<u64>().ok()) else { return Some(400) };
            if length.is_some_and(|l| l != n) {
                return Some(400);
            }
            if n >= u64::MAX - 1 {
                return Some(431); // 最大的两个值它另有用处
            }
            length = Some(n);
        }
    }
    Some(if chunked == Some(false) { 400 } else { 404 })
}

pub fn reply(request: &[u8], status: u16, unix: u64) -> Vec<u8> {
    let what = match status {
        404 => "404 Not Found",
        431 => "431 Request Header Fields Too Large",
        _ => "400 Bad Request",
    };
    let line = request.split(|c| *c == b'\n').find(|l| !matches!(l, [] | [b'\r'])).unwrap_or(&[]);
    // 版本不高于对方，那时也不必说明要关闭；对 HEAD 不写长度。
    let old = status == 404 && line.trim_ascii_end().ends_with(b"/1.0");
    let head = if old { "HTTP/1.0" } else { "HTTP/1.1" };
    let close = if old { "" } else { "connection: close\r\n" };
    let len = if status == 404 && line.starts_with(b"HEAD ") { "" } else { "content-length: 0\r\n" };
    let ((y, m, d), s) = (date(unix / 86400), unix % 86400);
    let week = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"][(unix / 86400 % 7) as usize];
    let month = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"][m as usize - 1];
    format!("{head} {what}\r\n{close}{len}date: {week}, {d:02} {month} {y} {:02}:{:02}:{:02} GMT\r\n\r\n", s / 3600, s / 60 % 60, s % 60).into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        for (days, want) in
            [(0, (1970, 1, 1)), (59, (1970, 3, 1)), (11_016, (2000, 2, 29)), (19_782, (2024, 2, 29)), (47_540, (2100, 2, 28)), (47_541, (2100, 3, 1))]
        {
            assert_eq!(date(days), want);
        }
    }

    #[test]
    fn like_hyper() {
        let max = [&b"GET / HTTP/1.1\r\nA: "[..], &[b'x'; 5000], b"\r\n\r\n"].concat();
        for (text, want) in [
            (&b"GET / HTTP/1.1\r\n\r\n"[..], Some(404)),
            (b"\r\n\nHEAD /a?b HTTP/1.0\nHost: a\nX:\t\xe4\n\nmore", Some(404)),
            (b"OPTIONS * HTTP/1.1\r\nA-b:\r\n\r\n", Some(404)),
            (&max, Some(404)),
            // 还不完整。
            (b"", None),
            (b"\r", None),
            (b"GET", None),
            (b"get ", None),
            (b"GET /index.htm", None),
            (b"GET / HT", None),
            (b"GET / HTTP/1.1", None),
            (b"GET / HTTP/1.1\r\nHos", None),
            (b"GET / HTTP/1.1\r\nHost: a\r\n\r", None),
            (&max[..5000], None),
            // 不等读完就知道不对。
            (b"\xa5", Some(400)),
            (b"\x16\x03\x01", Some(400)),
            (b" ", Some(400)),
            (b"\rG", Some(400)),
            (b"GET\r\n", Some(400)),
            (b"GET  /", Some(400)),
            (b"GET /\r\n", Some(400)),
            (b"GET /\xff ", Some(400)),
            (b"GET / HTTQ", Some(400)),
            (b"PRI * HTTP/2", Some(400)),
            (b"GET / HTTP/1.1x", Some(400)),
            (b"GET / HTTP/1.1\r\n folded: a", Some(400)),
            (b"GET / HTTP/1.1\r\nHost : a", Some(400)),
            (b"GET / HTTP/1.1\r\nHost: a\0", Some(400)),
            // 网址里不能有的字符，说不清长度的正文，太多的请求头，HTTP/2 的开头。
            (b"GET /<script> HTTP/1.1\r\n\r\n", Some(400)),
            (b"GET :// HTTP/1.1\r\n\r\n", Some(400)),
            (b"GET /%zz?a=b&c HTTP/1.1\r\n\r\n", Some(404)),
            (b"GET http://a.example/ HTTP/1.1\r\n\r\n", Some(404)),
            (b"POST / HTTP/1.1\r\nContent-Length: 5\r\ncontent-length: 5\r\n\r\n", Some(404)),
            (b"POST / HTTP/1.1\r\nContent-Length: 5\r\ncontent-length: 6\r\n\r\n", Some(400)),
            (b"POST / HTTP/1.1\r\nContent-Length: +5\r\n\r\n", Some(400)),
            (b"POST / HTTP/1.1\r\nContent-Length: 18446744073709551615\r\n\r\n", Some(431)),
            (b"POST / HTTP/1.1\r\nTransfer-Encoding: gzip, Chunked\r\nContent-Length: x\r\n\r\n", Some(404)),
            (b"POST / HTTP/1.1\r\nTransfer-Encoding: gzip\r\n\r\n", Some(400)),
            (b"POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n", Some(400)),
            (&[b"GET / HTTP/1.1\r\n", &b"a: b\r\n".repeat(100)[..], b"\r\n"].concat(), Some(404)),
            (&[b"GET / HTTP/1.1\r\n", &b"a: b\r\n".repeat(101)[..], b"\r\n"].concat(), Some(431)),
            (b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", Some(0)),
        ] {
            assert_eq!(judge(text), want, "{}", text.escape_ascii());
        }
        let r = |q: &[u8], status| String::from_utf8(reply(q, status, 1_000_000_000)).unwrap();
        let date = "date: Sun, 09 Sep 2001 01:46:40 GMT\r\n\r\n";
        for (q, status, want) in [
            (&b"GET / HTTP/1.1\r\n\r\n"[..], 404, "HTTP/1.1 404 Not Found\r\nconnection: close\r\ncontent-length: 0\r\n"),
            (b"\r\nGET / HTTP/1.0\r\n\r\n", 404, "HTTP/1.0 404 Not Found\r\ncontent-length: 0\r\n"),
            (b"HEAD / HTTP/1.1\n\n", 404, "HTTP/1.1 404 Not Found\r\nconnection: close\r\n"),
            (b"\x16\x03", 400, "HTTP/1.1 400 Bad Request\r\nconnection: close\r\ncontent-length: 0\r\n"),
            (b"GET / HTTP/1.1\r\n", 431, "HTTP/1.1 431 Request Header Fields Too Large\r\nconnection: close\r\ncontent-length: 0\r\n"),
        ] {
            assert_eq!(r(q, status), want.to_string() + date);
        }
    }

    /// 期望值出自 FIPS 180 的例子。
    #[test]
    fn sha1_vectors() {
        let hex = |d: &[u8]| sha1(d).iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(hex(b"abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(hex(b""), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"), "84983e441c3bd26ebaae4aa1f95129e5e54670f1");
        assert_eq!(hex(&[b'a'; 1_000_000]), "34aa973cd4c4daa4f61eeb2bdbad27316534016f");
    }

    /// 自签名证书与 openssl 做的结构相同，没有哪一项每次都一样，也没有哪一项能由公钥验算出来。
    #[test]
    fn certificates() {
        /// 逐个取出 DER 元素：标签和内容。
        fn split(mut d: &[u8]) -> Vec<(u8, &[u8])> {
            let mut out = vec![];
            while let [tag, n, rest @ ..] = d {
                let (n, rest) = match *n {
                    0x81 => (rest[0] as usize, &rest[1..]),
                    0x82 => ((rest[0] as usize) << 8 | rest[1] as usize, &rest[2..]),
                    n => (n as usize, rest),
                };
                out.push((*tag, &rest[..n]));
                d = &rest[n..];
            }
            out
        }
        let text = |s: &str| s.as_bytes().to_vec();
        let mut seen = std::collections::HashSet::new();
        for round in 0..20 {
            let names = [vec![], vec!["vpn.example.com".to_string(), "中文".into(), "192.0.2.7".into(), "2001:db8::1".into()]][round % 2].clone();
            let pem = self_signed(&names).unwrap();
            let der_ = CertificateDer::from_pem_slice(pem.as_bytes()).unwrap();
            assert!(PrivateKeyDer::from_pem_slice(pem.as_bytes()).is_ok() && !pem.contains("example"));
            let all = split(split(split(&der_)[0].1)[0].1); // tbsCertificate 的各项
            let (serial, issuer, dates, subject, spki, exts) = (all[1].1, all[3].1, split(all[4].1), all[5].1, all[6].1, split(all[7].1));
            assert!(issuer == subject && serial.len() <= 20 && serial[0] < 0x80);
            // ecdsa-with-SHA256，P-256。
            assert_eq!((all[2].1, split(spki)[1].1.len()), (&[6, 8, 42, 134, 72, 206, 61, 4, 3, 2][..], 66));
            // 主体里的各个字符串。
            let subject: Vec<Vec<u8>> = split(subject).iter().map(|x| split(split(x.1)[0].1)[1].1.to_vec()).collect();
            let key = &split(spki)[1].1[1..];
            let id = sha1(key);
            assert_ne!(serial[1..], id[1..]);
            let exts: Vec<(Vec<u8>, bool, Vec<u8>)> = split(exts[0].1)
                .iter()
                .map(|x| {
                    let v = split(x.1);
                    (v[0].1.to_vec(), v.len() == 3, v[v.len() - 1].1.to_vec())
                })
                .collect();
            let mut want = vec![
                (vec![85, 29, 14], false, [&[4, 20][..], &id].concat()),
                (vec![85, 29, 35], false, [&[0x30, 22, 0x80, 20][..], &id].concat()),
                (vec![85, 29, 19], true, vec![0x30, 3, 1, 1, 0xff]),
            ];
            if names.is_empty() {
                assert_eq!(subject, [text("AU"), text("Some-State"), text("Internet Widgits Pty Ltd")]);
            } else {
                assert_eq!(subject, [text("vpn.example.com")]);
                let six = [&[0x20, 1, 0xd, 0xb8][..], &[0; 11], &[1]].concat();
                let san = [&[0x30, 41, 0x82, 15][..], b"vpn.example.com", &[0x87, 4, 192, 0, 2, 7, 0x87, 16], &six].concat();
                want.push((vec![85, 29, 17], false, san));
            }
            assert_eq!(exts, want);
            let year = |d: &[u8]| std::str::from_utf8(&d[..2]).unwrap().parse::<u64>().unwrap() + 2000;
            let (from, to) = (dates[0].1, dates[1].1);
            assert!((3..=10).contains(&(year(to) - year(from))) && from[6..] == to[6..]);
            assert!(seen.insert(serial.to_vec()) && seen.insert(from[6..].to_vec()), "{from:?}"); // 序列号和时分秒
        }
    }
}
