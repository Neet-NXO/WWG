//! 发邮件：只管交给管理员指定的发信服务器（SMTP，RFC 5321），不自己投递。

use crate::fetch::{Timed, secure, trouble};
use crate::model::{Mail, Security};
use crate::oidc::base64;
use crate::util::{Time, secret};
use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::time::{Duration, Instant};

const TOTAL: Duration = Duration::from_secs(30);
/// 一个应答最多这么多字节。
const MOST: usize = 16 << 10;

type Result<T> = std::result::Result<T, String>;

trait Wire: Read + Write {}
impl<T: Read + Write> Wire for T {}
struct Smtp<'a> {
    host: &'a str,
    s: Box<dyn Wire>,
    /// 读到了、还没有用的。
    rest: Vec<u8>,
}
impl Smtp<'_> {
    /// 一个应答，可以有几行。
    fn read(&mut self) -> Result<(u16, String)> {
        let mut all = String::new();
        loop {
            while let Some(i) = self.rest.iter().position(|b| *b == b'\n') {
                let line: Vec<u8> = self.rest.drain(..=i).collect();
                let line = String::from_utf8_lossy(&line);
                let line = line.trim_end();
                let code: Option<u16> = line.get(..3).and_then(|c| c.parse().ok());
                let Some(code) = code else { return Err(format!("{} 不像是发信服务器", self.host)) };
                all += line.get(4..).unwrap_or("");
                all.push('\n');
                if line.as_bytes().get(3) != Some(&b'-') {
                    return Ok((code, all));
                }
            }
            let mut b = [0; 4096];
            let n = self.s.read(&mut b).map_err(|e| trouble(self.host, &e))?;
            if n == 0 || self.rest.len() + all.len() > MOST {
                return Err(trouble(self.host, &io::ErrorKind::UnexpectedEof.into()));
            }
            self.rest.extend(&b[..n]);
        }
    }
    fn write(&mut self, b: &[u8]) -> Result<()> {
        self.s.write_all(b).and_then(|()| self.s.flush()).map_err(|e| trouble(self.host, &e))
    }
    /// 应答不是 `want` 开头的就算不成。`what` 说的是在做什么。
    fn expect(&mut self, want: u16, what: &str) -> Result<String> {
        let (code, text) = self.read()?;
        if code / 100 == want {
            return Ok(text);
        }
        let text: String = text.split_whitespace().collect::<Vec<_>>().join(" ").chars().filter(|c| !c.is_control()).take(300).collect();
        Err(format!("发信服务器{what}：{code} {text}"))
    }
    fn ask(&mut self, line: &str, want: u16, what: &str) -> Result<String> {
        self.write(format!("{line}\r\n").as_bytes())?;
        self.expect(want, what)
    }
}

/// 能放进信头和命令里的邮箱地址。
pub fn address(s: &str) -> bool {
    let fine = |b: u8| b.is_ascii_graphic() && !b"<>()[],;:\\\"".contains(&b);
    s.len() <= 254 && s.bytes().all(fine) && s.split_once('@').is_some_and(|(a, b)| !a.is_empty() && !b.is_empty() && !b.contains('@'))
}
/// 密码能不能照这样的设置发出去：没有加密时只许发给本机。
pub fn guarded(m: &Mail) -> bool {
    m.security != Security::None || m.username.is_empty() || m.host == "localhost" || m.host.parse::<IpAddr>().is_ok_and(|a| a.is_loopback())
}

pub fn send(m: &Mail, to: &[String], subject: &str, text: &str) -> Result<()> {
    let until = Instant::now() + TOTAL;
    let s = Timed::connect(&m.host, m.port, until)?;
    let me = match s.local() {
        Ok(IpAddr::V4(a)) => format!("[{a}]"),
        Ok(IpAddr::V6(a)) => format!("[IPv6:{a}]"),
        Err(_) => "localhost".into(),
    };
    let hello = |c: &mut Smtp| c.ask(&format!("EHLO {me}"), 2, "不接受问候");
    let c = |s: Box<dyn Wire>| Smtp { host: &m.host, s, rest: vec![] };
    let (mut c, caps) = match m.security {
        Security::Tls => {
            let open = || {
                let mut c = c(Box::new(secure(&m.host, s)?));
                c.expect(2, "不接受连接")?;
                Ok(c)
            };
            // 收到的不是 TLS，是明文的问候。
            let mut c = open()
                .map_err(|e: String| if e.contains("InvalidContentType") { format!("{} 的这个端口一开始不加密，请改用 STARTTLS", m.host) } else { e })?;
            let caps = hello(&mut c)?;
            (c, caps)
        }
        Security::None => {
            let mut c = c(Box::new(s));
            c.expect(2, "不接受连接")?;
            let caps = hello(&mut c)?;
            (c, caps)
        }
        Security::Starttls => {
            // 换成加密之前先用明文说几句，所以另外留着连接。
            let plain = s.twin().map_err(|e| trouble(&m.host, &e))?;
            let mut p = c(Box::new(plain));
            // 直接加密的端口在等我们先说话，两边就都等着。
            p.expect(2, "不接受连接")
                .map_err(|e| if e.ends_with("太久没有应答") { e + "，这个端口可能要直接加密，可以改用 TLS" } else { e })?;
            if !hello(&mut p)?.lines().any(|l| l.trim().eq_ignore_ascii_case("STARTTLS")) {
                return Err("发信服务器不支持 STARTTLS，请改用 TLS".into());
            }
            p.ask("STARTTLS", 2, "不肯加密")?;
            if !p.rest.is_empty() {
                // 加密之前塞进来的内容不能当成加密之后的。
                return Err("发信服务器的应答不合规矩".into());
            }
            let mut c = c(Box::new(secure(&m.host, s)?));
            let caps = hello(&mut c)?;
            (c, caps)
        }
    };
    if !m.username.is_empty() {
        let kinds: Vec<String> = caps.lines().filter_map(|l| l.to_ascii_uppercase().strip_prefix("AUTH").map(str::to_string)).collect();
        let has = |k: &str| kinds.iter().any(|l| l.split([' ', '=']).any(|x| x == k));
        let refused = "不接受用户名和密码";
        if has("PLAIN") {
            c.ask(&format!("AUTH PLAIN {}", base64(format!("\0{}\0{}", m.username, m.password).as_bytes())), 2, refused)?;
        } else if has("LOGIN") {
            c.ask("AUTH LOGIN", 3, refused)?;
            c.ask(&base64(m.username.as_bytes()), 3, refused)?;
            c.ask(&base64(m.password.as_bytes()), 2, refused)?;
        } else {
            return Err("发信服务器不支持用密码登录".into());
        }
    }
    c.ask(&format!("MAIL FROM:<{}>", m.from), 2, "不接受这个发件人")?;
    let mut refused = vec![];
    for x in to {
        if let Err(e) = c.ask(&format!("RCPT TO:<{x}>"), 2, &format!("不接受收件人 {x}")) {
            refused.push(e);
        }
    }
    if let Some(e) = refused.first().filter(|_| refused.len() == to.len()) {
        return Err(e.clone());
    }
    refused.iter().for_each(|e| eprintln!("{e}"));
    c.ask("DATA", 3, "不接受邮件内容")?;
    c.write(&letter(m, to, subject, text, Time::now()))?;
    c.expect(2, "不接受这封邮件")?;
    let _ = c.write(b"QUIT\r\n");
    Ok(())
}

/// 整封信，连同表示结束的一点。正文是 Base64，不会有以点开头的行。
fn letter(m: &Mail, to: &[String], subject: &str, text: &str, now: Time) -> Vec<u8> {
    let place = m.from.rsplit('@').next().unwrap_or("wwg");
    let mut s = format!("From: WWG <{}>\r\nTo: {}\r\nSubject: {}\r\nDate: {}\r\n", m.from, to.join(",\r\n "), title(subject), now.mail());
    s += &format!("Message-ID: <{}@{place}>\r\nAuto-Submitted: auto-generated\r\nMIME-Version: 1.0\r\n", secret(24));
    s += "Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n";
    let body = base64(text.replace('\n', "\r\n").as_bytes());
    for l in body.as_bytes().chunks(76) {
        s += std::str::from_utf8(l).expect("Base64 都是 ASCII");
        s += "\r\n";
    }
    s += ".\r\n";
    s.into_bytes()
}
/// 信头里的中文，按 RFC 2047 分成几段，每段不超过 75 个字符。
fn title(s: &str) -> String {
    let mut parts = vec![String::new()];
    for c in s.chars().filter(|c| !c.is_control()) {
        if parts.last().is_some_and(|p| p.len() + c.len_utf8() > 45) {
            parts.push(String::new());
        }
        parts.last_mut().expect("至少有一段").push(c);
    }
    parts.iter().map(|p| format!("=?UTF-8?B?{}?=", base64(p.as_bytes()))).collect::<Vec<_>>().join("\r\n ")
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;
    use std::sync::mpsc::{Receiver, channel};

    /// 冒充发信服务器，把每次对话里收到的话交出来。`caps` 是它会的，`refuse` 开头的话都拒绝。
    pub fn fake(caps: &'static str, refuse: &'static str) -> (Mail, Receiver<Vec<String>>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let m = Mail {
            host: "127.0.0.1".into(),
            port: l.local_addr().unwrap().port(),
            security: Security::None,
            from: "wwg@example.com".into(),
            ..Default::default()
        };
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let (mut out, mut said, mut data) = (s.as_ref().unwrap().try_clone().unwrap(), vec![], false);
                out.write_all(b"220-hello\r\n220 there\r\n").unwrap();
                for l in BufReader::new(s.unwrap()).lines().map_while(io::Result::ok) {
                    let up = l.to_ascii_uppercase();
                    let answer = match () {
                        _ if data && l != "." => "",
                        _ if data => {
                            data = false;
                            "250 ok\r\n"
                        }
                        _ if !refuse.is_empty() && up.starts_with(refuse) => "550 5.7.1 go\taway\r\n",
                        _ if up.starts_with("EHLO") => caps,
                        _ if up == "DATA" => {
                            data = true;
                            "354 go\r\n"
                        }
                        _ if up == "AUTH LOGIN" || said.last().is_some_and(|l: &String| l == "AUTH LOGIN") => "334 VXNlcg==\r\n",
                        _ => "250 ok\r\n",
                    };
                    said.push(l);
                    out.write_all(answer.as_bytes()).unwrap();
                }
                if tx.send(said).is_err() {
                    return;
                }
            }
        });
        (m, rx)
    }
    const CAPS: &str = "250-me\r\n250-SIZE 1000\r\n250 AUTH LOGIN PLAIN\r\n";
    fn mails(l: &[&str]) -> Vec<String> {
        l.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn conversation() {
        let (m, rx) = fake(CAPS, "");
        let m = Mail { username: "u".into(), password: "p".into(), ..m };
        send(&m, &mails(&["a@x", "b@x"]), "WWG：设备等待批准：一台名称特别特别特别特别长的设备", "第一行\n.\n第二行\n").unwrap();
        let said = rx.recv().unwrap();
        assert_eq!(said[..5], mails(&["EHLO [127.0.0.1]", "AUTH PLAIN AHUAcA==", "MAIL FROM:<wwg@example.com>", "RCPT TO:<a@x>", "RCPT TO:<b@x>"]));
        assert!(said[5] == "DATA" && said[6] == "From: WWG <wwg@example.com>" && said[7] == "To: a@x," && said[8] == " b@x");
        assert!(said[9].starts_with("Subject: =?UTF-8?B?V1dH") && said[10].starts_with(" =?UTF-8?B?") && said.iter().all(|l| l.len() < 100));
        assert!(said.last().unwrap() == "QUIT" && said.contains(&base64("第一行\r\n.\r\n第二行\r\n".as_bytes())), "{said:?}");
        // 只会 LOGIN 的
        let (m, rx) = fake("250 AUTH=LOGIN\r\n", "");
        send(&Mail { username: "u".into(), password: "p".into(), ..m }, &mails(&["a@x"]), "x", "y").unwrap();
        assert_eq!(rx.recv().unwrap()[1..4], mails(&["AUTH LOGIN", "dQ==", "cA=="]));
    }

    #[test]
    fn refusals() {
        let to = mails(&["a@x", "b@x"]);
        let try_one = |refuse, m: &dyn Fn(Mail) -> Mail| {
            let (f, _rx) = fake(CAPS, refuse);
            send(&m(f), &to, "x", "y")
        };
        assert_eq!(try_one("RCPT TO:<A@X>", &|m| m), Ok(()), "还有别的收件人");
        assert_eq!(try_one("RCPT", &|m| m), Err("发信服务器不接受收件人 a@x：550 5.7.1 go away".into()));
        assert!(try_one("AUTH", &|m| Mail { username: "u".into(), ..m }).unwrap_err().contains("用户名和密码"));
        assert!(try_one("", &|m| Mail { security: Security::Starttls, ..m }).unwrap_err().contains("不支持 STARTTLS"));
        assert!(try_one("DATA", &|m| m).is_err() && try_one("MAIL", &|m| m).is_err());
        let gone = Mail { host: "127.0.0.1".into(), port: 1, security: Security::None, ..Default::default() };
        assert!(send(&gone, &to, "x", "y").unwrap_err().starts_with("连不上 127.0.0.1"));
        for (a, fine) in
            [("a@b", true), ("a.b+c@d.example", true), ("a", false), ("a@", false), ("a@b@c", false), ("a@b>\r\nX", false), ("a b@c", false), ("甲@b", false)]
        {
            assert_eq!(address(a), fine, "{a}");
        }
        assert_eq!(Time::parse("2026-12-26T20:05:09.123Z").unwrap().mail(), "Sat, 26 Dec 2026 20:05:09 +0000");
        assert_eq!(Time(1).mail(), "Thu, 1 Jan 1970 00:00:00 +0000");
        let far = |security| guarded(&Mail { host: "mail.example".into(), username: "u".into(), security, ..Default::default() });
        assert!(far(Security::Tls) && far(Security::Starttls) && !far(Security::None));
    }
}
