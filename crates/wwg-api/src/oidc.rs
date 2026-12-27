//! 用外部身份服务登录（OpenID Connect 的授权码方式，带 PKCE）。
//!
//! 身份令牌由控制器直接从身份服务的令牌接口取得，中间只有一条核对过证书的 TLS 连接，按 OpenID Connect Core
//! 3.1.3.7 第 6 条不必再验签名；签发者、受众、期限和随机数照样核对。

use crate::fetch;
use crate::model::Idp;
use crate::util::{Time, percent, same, secret};
use aws_lc_rs::digest::{SHA256, digest};
use serde::Deserialize;
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

type Result<T> = std::result::Result<T, String>;

/// 从跳到身份服务到回来，最多这么久（秒）。
pub const PATIENCE: i64 = 600;
/// 身份服务的配置记这么久（秒）。
const KEEP: i64 = 3600;
/// 同时在等的登录。
const WAITING: usize = 1000;

#[derive(Clone, Debug, Deserialize)]
struct Meta {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    #[serde(default)]
    userinfo_endpoint: Option<String>,
    #[serde(default)]
    token_endpoint_auth_methods_supported: Vec<String>,
}
struct Waiting {
    idp: String,
    nonce: String,
    verifier: String,
    back: String,
    until: Time,
}
#[derive(Default)]
pub struct Sso {
    metas: Mutex<HashMap<String, (Meta, Time)>>,
    waiting: Mutex<HashMap<String, Waiting>>,
}
/// 身份服务说的是谁。
#[derive(Debug, PartialEq)]
pub struct Person {
    pub sub: String,
    pub email: String,
    pub name: String,
    /// 所要的那一项声明里的组名；没有这一项时为空。
    pub groups: Option<Vec<String>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}
fn get(url: &str, auth: Option<&str>, form: Option<&str>) -> Result<Map<String, Value>> {
    if !fetch::safe(url) {
        return Err(format!("身份服务给出的网址不是 HTTPS：{url}"));
    }
    let (code, b) = fetch::call(url, auth, form)?;
    let v = serde_json::from_slice::<Map<String, Value>>(&b);
    if code != 200 {
        let why = v.ok().and_then(|v| ["error_description", "error"].iter().find_map(|k| Some(v.get(*k)?.as_str()?.chars().take(200).collect::<String>())));
        return Err(format!("身份服务答了 {code}{}", why.map_or(String::new(), |w| format!("：{w}"))));
    }
    v.map_err(|_| "身份服务的应答不是 JSON".into())
}

impl Sso {
    /// 读身份服务的配置。
    fn meta(&self, issuer: &str, now: Time) -> Result<Meta> {
        if let Some((m, until)) = lock(&self.metas).get(issuer)
            && now < *until
        {
            return Ok(m.clone());
        }
        let v = get(&format!("{}/.well-known/openid-configuration", issuer.trim_end_matches('/')), None, None)?;
        let m: Meta = serde_json::from_value(Value::Object(v)).map_err(|_| "这个地址没有给出 OpenID Connect 的配置")?;
        if m.issuer.trim_end_matches('/') != issuer.trim_end_matches('/') {
            return Err(format!("签发地址应填写成身份服务自己声明的 {}", m.issuer));
        }
        if !fetch::safe(&m.authorization_endpoint) {
            return Err("身份服务的登录网址不是 HTTPS".into());
        }
        lock(&self.metas).insert(issuer.into(), (m.clone(), now.plus_secs(KEEP)));
        Ok(m)
    }
    /// 保存设置之前试一次，填错了马上知道。
    pub fn check(&self, issuer: &str) -> Result<()> {
        lock(&self.metas).remove(issuer);
        self.meta(issuer, Time::now()).map(|_| ())
    }

    /// 开始登录。返回要跳去的网址和这次登录的编号，编号同时要记在浏览器的 cookie 里。
    pub fn begin(&self, id: &str, idp: &Idp, back: &str, pick: bool) -> Result<(String, String)> {
        let now = Time::now();
        let m = self.meta(&idp.issuer, now)?;
        let (state, nonce, verifier) = (secret(43), secret(43), secret(64));
        let hash = challenge(&verifier);
        let mut q = vec![
            ("response_type", "code"),
            ("scope", "openid profile email"),
            ("client_id", &idp.client_id),
            ("redirect_uri", back),
            ("state", &state),
            ("nonce", &nonce),
            ("code_challenge", &hash),
            ("code_challenge_method", "S256"),
        ];
        if pick {
            q.push(("prompt", "select_account"));
        }
        let to = format!("{}{}{}", m.authorization_endpoint, if m.authorization_endpoint.contains('?') { '&' } else { '?' }, form(&q));
        let mut w = lock(&self.waiting);
        w.retain(|_, x| x.until > now);
        if w.len() >= WAITING {
            return Err("正在登录的人太多，请稍后再试".into());
        }
        w.insert(state.clone(), Waiting { idp: id.into(), nonce, verifier, back: back.into(), until: now.plus_secs(PATIENCE) });
        Ok((to, state))
    }
    /// 这次登录用的是哪个身份服务。每个编号只能用一次。
    pub fn take(&self, state: &str) -> Option<(String, Turn)> {
        let w = lock(&self.waiting).remove(state).filter(|w| w.until > Time::now())?;
        Some((w.idp, Turn { nonce: w.nonce, verifier: w.verifier, back: w.back }))
    }
    pub fn finish(&self, idp: &Idp, t: &Turn, code: &str, groups: Option<&str>) -> Result<Person> {
        let now = Time::now();
        let m = self.meta(&idp.issuer, now)?;
        let mut q = vec![("grant_type", "authorization_code"), ("code", code), ("redirect_uri", &t.back), ("code_verifier", &t.verifier)];
        let basic = base64(format!("{}:{}", percent(&idp.client_id), percent(&idp.client_secret)).as_bytes());
        let how = &m.token_endpoint_auth_methods_supported;
        // 没有写明时，规范的默认是放在 Authorization 头里。
        let post = how.iter().any(|x| x == "client_secret_post") && !how.iter().any(|x| x == "client_secret_basic");
        if post {
            q.extend([("client_id", idp.client_id.as_str()), ("client_secret", &idp.client_secret)]);
        }
        let v = get(&m.token_endpoint, (!post).then(|| format!("Basic {basic}")).as_deref(), Some(&form(&q)))?;
        let word = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("");
        let mut c = claims(word("id_token")).ok_or("身份服务没有给出合格的身份令牌")?;
        let sub = verify(&c, &m.issuer, &idp.client_id, &t.nonce, now)?;
        let lacks = |c: &Map<String, Value>| !c.contains_key("email") || !c.contains_key("name") || groups.is_some_and(|g| !c.contains_key(g));
        // 有的身份服务只在用户信息接口里给邮箱和组。令牌里已有的以令牌为准。
        if let Some(u) = m.userinfo_endpoint.as_ref().filter(|_| lacks(&c) && !word("access_token").is_empty()) {
            let more = get(u, Some(&format!("Bearer {}", word("access_token"))), None)?;
            if more.get("sub") == c.get("sub") {
                for (k, v) in more {
                    c.entry(k).or_insert(v);
                }
            }
        }
        let text = |k: &str| c.get(k).and_then(Value::as_str).unwrap_or("").trim().chars().filter(|c| !c.is_control()).collect::<String>();
        let email = [text("email"), text("preferred_username")].into_iter().find(|e| e.contains('@')).unwrap_or_default().to_lowercase();
        let name = [text("name"), text("preferred_username"), email.clone(), sub.clone()].into_iter().find(|n| !n.is_empty());
        let groups = groups.and_then(|g| {
            Some(match c.get(g)? {
                Value::Array(a) => a.iter().filter_map(Value::as_str).map(String::from).collect(),
                Value::String(s) => vec![s.clone()],
                _ => return None,
            })
        });
        Ok(Person { sub, email: email.chars().take(254).collect(), name: name.unwrap_or_default().chars().take(100).collect(), groups })
    }
}
/// 一次登录里要对上的几个随机数。
pub struct Turn {
    nonce: String,
    verifier: String,
    back: String,
}

fn claims(token: &str) -> Option<Map<String, Value>> {
    let mut p = token.split('.');
    let (_, body, _) = (p.next()?, p.next()?, p.next()?);
    serde_json::from_slice(&unbase64url(body)?).ok()
}
/// 核对身份令牌，返回这个人在身份服务里的编号。
fn verify(c: &Map<String, Value>, issuer: &str, client: &str, nonce: &str, now: Time) -> Result<String> {
    let text = |k: &str| c.get(k).and_then(Value::as_str).unwrap_or("");
    let tenant = issuer.contains("{tenantid}");
    if text("iss").is_empty() || text("iss") != issuer.replace("{tenantid}", text("tid")) {
        return Err("身份令牌的签发者不对".into());
    }
    let (aud, sole) = match c.get("aud") {
        Some(Value::String(a)) => (a == client, true),
        Some(Value::Array(a)) => (a.iter().any(|x| x == client), a.len() == 1),
        _ => (false, true),
    };
    if !aud || (!sole || c.contains_key("azp")) && text("azp") != client {
        return Err("身份令牌不是发给这个控制台的".into());
    }
    // 两边的时钟可以差一点。
    if c.get("exp").and_then(Value::as_f64).is_none_or(|t| (t as i64).saturating_add(120) < now.0 / 1000) {
        return Err("身份令牌已经过期，请核对服务器的时间".into());
    }
    if !same(text("nonce").as_bytes(), nonce.as_bytes()) {
        return Err("身份令牌不属于这次登录".into());
    }
    let sub = text("sub");
    if sub.is_empty() || sub.len() > 255 {
        return Err("身份令牌里没有用户编号".into());
    }
    Ok(if tenant { format!("{}/{sub}", text("tid")) } else { sub.into() })
}

pub fn challenge(verifier: &str) -> String {
    base64url(digest(&SHA256, verifier.as_bytes()).as_ref())
}
fn form(q: &[(&str, &str)]) -> String {
    q.iter().map(|(k, v)| format!("{k}={}", percent(v))).collect::<Vec<_>>().join("&")
}
const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
pub fn base64url(b: &[u8]) -> String {
    let mut out = String::with_capacity(b.len().div_ceil(3) * 4);
    for c in b.chunks(3) {
        let n = u32::from_be_bytes([0, c[0], *c.get(1).unwrap_or(&0), *c.get(2).unwrap_or(&0)]);
        out.extend((0..=c.len()).map(|i| A[(n >> (18 - 6 * i) & 63) as usize] as char));
    }
    out
}
pub fn base64(b: &[u8]) -> String {
    let mut s = base64url(b).replace('-', "+").replace('_', "/");
    s.extend(std::iter::repeat_n('=', (4 - s.len() % 4) % 4));
    s
}
#[cfg(test)]
pub fn unbase64(s: &str) -> Option<Vec<u8>> {
    unbase64url(&s.replace('+', "-").replace('/', "_"))
}
fn unbase64url(s: &str) -> Option<Vec<u8>> {
    let (mut out, mut acc, mut bits) = (vec![], 0u32, 0);
    for c in s.trim_end_matches('=').bytes() {
        acc = acc << 6 | A.iter().position(|x| *x == c)? as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn encodings() {
        for (raw, text) in [("", ""), ("f", "Zg"), ("fo", "Zm8"), ("foo", "Zm9v"), ("foob", "Zm9vYg"), ("\u{3ff}?>", "z78_Pg")] {
            assert_eq!(base64url(raw.as_bytes()), text);
            assert_eq!(unbase64url(text).unwrap(), raw.as_bytes());
        }
        assert_eq!(
            (base64(b"f"), base64(b"fo"), base64(b"foo"), base64("\u{3ff}?>".as_bytes())),
            ("Zg==".into(), "Zm8=".into(), "Zm9v".into(), "z78/Pg==".into())
        );
        assert_eq!(unbase64url("a b"), None);
        // RFC 7636 附录 B
        let v = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        assert_eq!(challenge(v), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
    }

    #[test]
    fn tokens_are_checked() {
        let now = Time(1_800_000_000_000);
        let good = json!({"iss": "https://id", "aud": "me", "exp": 1_800_000_000, "nonce": "n", "sub": "u1"});
        let with = |k: &str, v: Value| {
            let mut c = good.as_object().unwrap().clone();
            if v.is_null() {
                drop(c.remove(k))
            } else {
                drop(c.insert(k.into(), v))
            }
            verify(&c, "https://id", "me", "n", now)
        };
        assert_eq!(with("x", json!(1)), Ok("u1".into()));
        assert_eq!(with("aud", json!(["me"])), Ok("u1".into()));
        assert_eq!(with("azp", json!("me")), Ok("u1".into()));
        for (k, v) in [
            ("iss", json!("https://evil")),
            ("iss", Value::Null),
            ("aud", json!("you")),
            ("aud", Value::Null),
            ("aud", json!(["me", "you"])), // 多个受众时要写明发给谁
            ("azp", json!("you")),
            ("exp", json!(1_799_999_000)),
            ("exp", Value::Null),
            ("nonce", json!("m")),
            ("nonce", Value::Null),
            ("sub", json!("")),
        ] {
            assert!(with(k, v.clone()).is_err(), "{k}={v}");
        }
        // 多租户：签发者里的租户以令牌为准，编号也带上租户。
        let c = json!({"iss": "https://ms/t9/v2.0", "tid": "t9", "aud": "me", "exp": 1_800_000_000, "nonce": "n", "sub": "u1"});
        assert_eq!(verify(c.as_object().unwrap(), "https://ms/{tenantid}/v2.0", "me", "n", now), Ok("t9/u1".into()));
    }
    #[test]
    fn waiting_logins_are_single_use() {
        let s = Sso::default();
        let w = |until| Waiting { idp: "a".into(), nonce: "n".into(), verifier: "v".into(), back: "b".into(), until };
        lock(&s.waiting).insert("x".into(), w(Time::now().plus_secs(9)));
        lock(&s.waiting).insert("y".into(), w(Time::now().plus_secs(-9)));
        assert_eq!(s.take("x").map(|t| t.0), Some("a".into()));
        assert!(s.take("x").is_none() && s.take("y").is_none());
    }
}
