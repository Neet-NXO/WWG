//! 时间、编号、随机令牌和几种编码。都很小，不为它们引入依赖。

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

/// Unix 毫秒。0 表示“从未发生”，写成 `0001-01-01T00:00:00Z`，与 NetBird 相同。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Time(pub i64);

impl Time {
    pub const NEVER: Time = Time(0);

    pub fn now() -> Time {
        let d = SystemTime::now().duration_since(UNIX_EPOCH);
        Time(d.map(|d| d.as_millis() as i64).unwrap_or(1).max(1))
    }

    pub fn plus_secs(self, s: i64) -> Time {
        Time(self.0.saturating_add(s.saturating_mul(1000)))
    }

    pub fn is_never(self) -> bool {
        self.0 == 0
    }

    /// 邮件里的写法：`Sat, 26 Dec 2026 20:05:00 +0000`。
    pub fn mail(self) -> String {
        const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
        const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
        let days = self.0.div_euclid(86_400_000);
        let (y, m, d) = civil_from_days(days);
        let clock = self.to_string().get(11..19).unwrap_or("00:00:00").to_string();
        format!("{}, {d} {} {y} {clock} +0000", DAYS[days.rem_euclid(7) as usize], MONTHS[m as usize - 1])
    }

    pub fn parse(s: &str) -> Option<Time> {
        let b = s.as_bytes();
        if b.len() < 20 || !s.is_ascii() {
            return None;
        }
        let num = |r: std::ops::Range<usize>| -> Option<i64> {
            let t = &s[r];
            t.bytes().all(|c| c.is_ascii_digit()).then(|| t.parse().ok())?
        };
        let (y, mo, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
        let (h, mi, se) = (num(11..13)?, num(14..16)?, num(17..19)?);
        let seps = b[4] == b'-' && b[7] == b'-' && b[13] == b':' && b[16] == b':';
        if !seps || !matches!(b[10], b'T' | b't' | b' ') {
            return None;
        }
        if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 60 {
            return None;
        }
        let mut i = 19;
        let mut ms = 0;
        if b[i] == b'.' {
            i += 1;
            let start = i;
            while i < b.len() && b[i].is_ascii_digit() {
                if i - start < 3 {
                    ms = ms * 10 + (b[i] - b'0') as i64;
                }
                i += 1;
            }
            if i == start {
                return None;
            }
            for _ in (i - start)..3 {
                ms *= 10;
            }
        }
        let off = match b.get(i)? {
            b'Z' | b'z' if i + 1 == b.len() => 0,
            c @ (b'+' | b'-') if i + 6 == b.len() && b[i + 3] == b':' => {
                let v = num(i + 1..i + 3)? * 3600 + num(i + 4..i + 6)? * 60;
                if *c == b'+' { v } else { -v }
            }
            _ => return None,
        };
        if (y, mo, d) == (1, 1, 1) {
            return Some(Time::NEVER);
        }
        let secs = days_from_civil(y, mo, d) * 86400 + h * 3600 + mi * 60 + se - off;
        Some(Time(secs * 1000 + ms))
    }
}

// 公历与天数互换，算法见 Howard Hinnant 的 chrono 论文。
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    era * 146097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + (m <= 2) as i64, m, doy - (153 * mp + 2) / 5 + 1)
}

impl fmt::Display for Time {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_never() {
            return f.write_str("0001-01-01T00:00:00Z");
        }
        let (secs, ms) = (self.0.div_euclid(1000), self.0.rem_euclid(1000));
        let (y, m, d) = civil_from_days(secs.div_euclid(86400));
        let s = secs.rem_euclid(86400);
        write!(f, "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)?;
        if ms != 0 {
            write!(f, ".{ms:03}")?;
        }
        f.write_str("Z")
    }
}

impl Serialize for Time {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Time {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Time, D::Error> {
        let s = String::deserialize(d)?;
        Time::parse(&s).ok_or_else(|| serde::de::Error::custom("时间格式应为 2026-01-02T15:04:05Z"))
    }
}

pub fn random<const N: usize>() -> [u8; N] {
    let mut b = [0; N];
    wwg_base::random(&mut b);
    b
}

/// 20 个字符的编号：4 字节时间加 8 字节随机数，按建立时间大致有序。
pub fn new_id() -> String {
    const A: &[u8; 32] = b"0123456789abcdefghijklmnopqrstuv";
    let mut raw = [0u8; 13];
    raw[..4].copy_from_slice(&((Time::now().0 / 1000) as u32).to_be_bytes());
    raw[4..12].copy_from_slice(&random::<8>());
    base32(&raw, A)[..20].to_string()
}

fn base32(raw: &[u8], alphabet: &[u8; 32]) -> String {
    let mut out = String::with_capacity(raw.len().div_ceil(5) * 8);
    let (mut acc, mut bits) = (0u32, 0);
    for &b in raw {
        acc = acc << 8 | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(alphabet[(acc >> bits & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(alphabet[(acc << (5 - bits) & 31) as usize] as char);
    }
    out
}

/// RFC 4648 的 Base32，不带填充。两步验证的密钥用它。
pub fn base32_rfc(raw: &[u8]) -> String {
    base32(raw, b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
}

/// `n` 个字母或数字，每个约 5.95 比特。
pub fn secret(n: usize) -> String {
    const A: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let mut s = String::with_capacity(n);
    while s.len() < n {
        // 丢掉 248 以上的取值，各字符概率才相等。
        for b in random::<32>().into_iter().filter(|b| *b < 248) {
            if s.len() < n {
                s.push(A[(b % 62) as usize] as char);
            }
        }
    }
    s
}

/// 网址里的百分号编码。
pub fn percent(s: &str) -> String {
    s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-._~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.is_ascii() {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

/// 耗时与内容无关的比较。长度不是秘密。
pub fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_round_trip() {
        for (ms, s) in [
            (1_000, "1970-01-01T00:00:01Z"),
            (951_782_400_000, "2000-02-29T00:00:00Z"),
            (1_798_298_921_123, "2026-12-26T15:28:41.123Z"),
            (0, "0001-01-01T00:00:00Z"),
        ] {
            assert_eq!(Time(ms).to_string(), s);
            assert_eq!(Time::parse(s), Some(Time(ms)));
        }
        assert_eq!(Time::parse("2026-12-26T23:28:41.1234567+08:00"), Some(Time(1_798_298_921_123)));
        for bad in ["", "2026-13-01T00:00:00Z", "2026-12-26T15:28:41", "2026-12-26T15:28:41.Z", "+026-12-26T15:28:41Z"] {
            assert_eq!(Time::parse(bad), None, "{bad}");
        }
        // 连续四百年逐日往返。
        for z in 0..146_097 {
            let (y, m, d) = civil_from_days(z);
            assert_eq!(days_from_civil(y, m, d), z);
        }
    }

    #[test]
    fn encodings() {
        assert_eq!(base32_rfc(b"foobar"), "MZXW6YTBOI");
        assert_eq!(unhex(&hex(&[0, 1, 254, 255])), Some(vec![0, 1, 254, 255]));
        assert_eq!(unhex("0g"), None);
        assert_eq!(unhex("é0"), None);
        assert_eq!((new_id().len(), secret(40).len()), (20, 40));
        assert_ne!(new_id(), new_id());
        assert!(same(b"ab", b"ab") && !same(b"ab", b"ac") && !same(b"ab", b"abc"));
    }
}
