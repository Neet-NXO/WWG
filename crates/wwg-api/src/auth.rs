//! 密码、两步验证、令牌，以及对猜密码的限制。

use crate::error::{Fail, Result};
use crate::model::{Totp, User};
use crate::util::{Time, base32_rfc, hex, percent, random, same, secret, unhex};
use argon2::{Algorithm, Argon2, Params, Version};
use aws_lc_rs::hmac;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};

/// OWASP 建议的 Argon2id 最低参数：19 MiB、2 轮。
const COST: (u32, u32, u32) = (19 << 10, 2, 1);
/// 同时只算一个，免得有人用大量登录请求耗尽内存。
static ONE: Mutex<()> = Mutex::new(());

fn argon(password: &str, salt: &[u8], (m, t, p): (u32, u32, u32)) -> Option<[u8; 32]> {
    let mut out = [0; 32];
    let params = Params::new(m, t, p, Some(32)).ok()?;
    let _one = ONE.lock().unwrap_or_else(PoisonError::into_inner);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params).hash_password_into(password.as_bytes(), salt, &mut out).ok()?;
    Some(out)
}
/// 写成 `argon2id$m$t$p$盐$散列`，以后调整参数不影响旧密码。
pub fn hash_password(password: &str) -> String {
    let salt = random::<16>();
    let (m, t, p) = COST;
    format!("argon2id${m}${t}${p}${}${}", hex(&salt), hex(&argon(password, &salt, COST).expect("参数固定且合法")))
}
/// 没有这个用户时也照算一遍，从耗时看不出邮箱是否存在。
pub fn check_password(password: &str, stored: Option<&str>) -> bool {
    let known = stored.and_then(|s| {
        let v: Vec<&str> = s.split('$').collect();
        let [_, m, t, p, salt, want] = v[..] else { return None };
        Some(((m.parse().ok()?, t.parse().ok()?, p.parse().ok()?), unhex(salt)?, unhex(want)?))
    });
    match known {
        Some((cost, salt, want)) => argon(password, &salt, cost).is_some_and(|h| same(&h, &want)),
        None => {
            argon(password, &[0; 16], COST);
            false
        }
    }
}
const LONGEST: usize = 256;
pub fn long_enough(p: &str) -> Result<()> {
    if p.chars().count() < 8 || p.len() > LONGEST {
        return Err(Fail::invalid("密码至少要 8 个字符，最多 256 字节。"));
    }
    Ok(())
}
/// 与 NetBird 的要求相同。
pub fn strong(p: &str) -> Result<()> {
    long_enough(p)?;
    let has = |f: fn(&char) -> bool| p.chars().any(|c| f(&c));
    if has(char::is_ascii_digit) && has(char::is_ascii_uppercase) && has(|c| !c.is_ascii_alphanumeric()) {
        return Ok(());
    }
    Err(Fail::invalid("密码里要有数字、大写字母和符号各至少一个。"))
}
/// 满足上面要求的初始密码。
pub fn initial_password() -> String {
    format!("{}-{}A7", secret(8), secret(8))
}

/// 令牌只存散列。令牌本身有 200 多比特随机数，不需要慢散列。
pub fn digest(token: &str) -> String {
    hex(&wwg_crypto::hash(&[b"wwg api token", token.as_bytes()]))
}

const STEP: u64 = 30;
pub fn code_at(key: &[u8], step: u64) -> u32 {
    let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key), &step.to_be_bytes());
    let t = tag.as_ref();
    let i = (t[19] & 15) as usize;
    (u32::from_be_bytes([t[i], t[i + 1], t[i + 2], t[i + 3]]) & 0x7fff_ffff) % 1_000_000
}
impl Totp {
    pub fn new() -> Totp {
        Totp { secret: hex(&random::<20>()), on: false, recovery: vec![], last: 0 }
    }
    pub fn base32(&self) -> String {
        base32_rfc(&unhex(&self.secret).unwrap_or_default())
    }
    pub fn uri(&self, email: &str) -> String {
        format!("otpauth://totp/WWG:{}?secret={}&issuer=WWG&algorithm=SHA1&digits=6&period=30", percent(email), self.base32())
    }
    /// 前后各容许一个时间片。用过的时间片不再接受。
    pub fn accept(&mut self, code: &str, now: Time) -> bool {
        let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
        let (Some(key), step) = (unhex(&self.secret), now.0 as u64 / 1000 / STEP) else { return false };
        if code.len() == 6 {
            let hit =
                (step.saturating_sub(1)..=step + 1).filter(|s| *s > self.last).find(|s| same(format!("{:06}", code_at(&key, *s)).as_bytes(), code.as_bytes()));
            if let Some(s) = hit {
                self.last = s;
            }
            return hit.is_some();
        }
        let hash = digest(&code.to_ascii_lowercase());
        let at = self.recovery.iter().position(|r| same(r.as_bytes(), hash.as_bytes()));
        at.map(|i| self.recovery.remove(i)).is_some()
    }
    /// 生成 10 个恢复码，返回明文，自己只留散列。
    pub fn enable(&mut self) -> Vec<String> {
        let codes: Vec<String> = (0..10).map(|_| secret(12).to_ascii_lowercase()).map(|s| format!("{}-{}", &s[..6], &s[6..])).collect();
        self.recovery = codes.iter().map(|c| digest(c)).collect();
        self.on = true;
        codes
    }
}
impl User {
    pub fn totp_on(&self) -> bool {
        self.totp.as_ref().is_some_and(|t| t.on)
    }
}

/// 连续猜错的次数。只在内存里：重启清零无妨，因为每次猜测本身就要几十毫秒。
#[derive(Default)]
pub struct Guard(Mutex<HashMap<String, (u32, Time)>>);
const FORGET: i64 = 15 * 60;
impl Guard {
    /// 同一来源猜同一账号从第 6 次起要等；同一来源、同一账号各自的总数放得宽些，免得别人能把管理员锁在外面。
    fn keys(ip: Option<IpAddr>, email: &str) -> [(String, u32); 3] {
        // IPv6 的使用者手里至少有一个 /64。
        let ip = match ip {
            Some(IpAddr::V6(a)) => format!("{:x?}", &a.segments()[..4]),
            Some(a) => a.to_string(),
            None => String::new(),
        };
        [(format!("{ip} {email}"), 5), (format!("ip {ip}"), 30), (format!("mail {email}"), 100)]
    }
    pub fn check(&self, ip: Option<IpAddr>, email: &str, now: Time) -> Result<()> {
        let m = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let keys = Self::keys(ip, email);
        let wait = keys.iter().filter_map(|(k, free)| {
            let (n, at) = m.get(k)?;
            let over = n.checked_sub(*free)?;
            let until = at.plus_secs((5i64 << over.min(8)).min(FORGET));
            (until > now).then(|| (until.0 - now.0 + 999) / 1000)
        });
        match wait.max() {
            Some(s) => Err(Fail { retry_after: Some(s as u32), ..Fail::new(429, format!("尝试次数太多，请在 {s} 秒后再试。")) }),
            None => Ok(()),
        }
    }
    pub fn failed(&self, ip: Option<IpAddr>, email: &str, now: Time) {
        let mut m = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if m.len() > 4096 {
            m.retain(|_, v| v.1.plus_secs(FORGET) > now);
        }
        for (k, _) in Self::keys(ip, email) {
            let e = m.entry(k).or_insert((0, now));
            *e = if e.1.plus_secs(FORGET) > now { (e.0 + 1, now) } else { (1, now) };
        }
    }
    pub fn passed(&self, ip: Option<IpAddr>, email: &str) {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).remove(&Self::keys(ip, email)[0].0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwords() {
        let h = hash_password("正确的 Password-1");
        assert!(check_password("正确的 Password-1", Some(&h)));
        assert!(!check_password("password-1", Some(&h)) && !check_password("x", None) && !check_password("x", Some("坏的")));
        assert_ne!(h, hash_password("正确的 Password-1"));
        assert!(strong(&initial_password()).is_ok() && strong("Abcdef-1").is_ok());
        for bad in ["Ab-1", "abcdefg-1", "Abcdefgh1", "Abcdefg-"] {
            assert!(strong(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn rfc6238() {
        let key = b"12345678901234567890";
        for (t, want) in [(59, 287082), (1111111109, 81804), (1111111111, 50471), (1234567890, 5924), (2000000000, 279037), (20000000000, 353130)] {
            assert_eq!(code_at(key, t / STEP), want);
        }
    }

    #[test]
    fn totp_codes_work_once() {
        let mut t = Totp::new();
        let now = Time(1_800_000_000_000);
        let code = |t: &Totp, s: i64| format!("{:06}", code_at(&unhex(&t.secret).unwrap(), (now.0 / 1000 + s) as u64 / STEP));
        let (old, cur, far) = (code(&t, -30), code(&t, 0), code(&t, 90));
        assert!(!t.accept(&far, now));
        assert!(t.accept(&old, now) && t.accept(&cur, now));
        assert!(!t.accept(&cur, now) && !t.accept(&old, now));
        let r = t.enable();
        assert_eq!(r.len(), 10);
        assert!(t.accept(&r[3].to_uppercase(), now) && !t.accept(&r[3], now) && t.accept(&r[4], now));
        assert_eq!(t.recovery.len(), 8);
        assert!(t.uri("a b@c.d").starts_with("otpauth://totp/WWG:a%20b%40c.d?secret="));
    }

    #[test]
    fn guessing_slows_down() {
        let (g, now, ip) = (Guard::default(), Time(1_800_000_000_000), Some("10.0.0.1".parse().unwrap()));
        for _ in 0..4 {
            g.failed(ip, "a", now);
        }
        assert!(g.check(ip, "a", now).is_ok());
        g.failed(ip, "a", now);
        assert_eq!(g.check(ip, "a", now).unwrap_err().retry_after, Some(5));
        // 换个来源、换个账号都不受影响；过了时间可以再试，再错就等得更久。
        assert!(g.check(Some("10.0.0.2".parse().unwrap()), "a", now).is_ok() && g.check(ip, "b", now).is_ok());
        let later = now.plus_secs(6);
        assert!(g.check(ip, "a", later).is_ok());
        g.failed(ip, "a", later);
        assert_eq!(g.check(ip, "a", later).unwrap_err().retry_after, Some(10));
        g.passed(ip, "a");
        assert!(g.check(ip, "a", later).is_ok());
    }
}
