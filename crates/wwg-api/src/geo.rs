//! 按地址查所在的国家和城市，用 MaxMind DB 格式的数据库文件（DB-IP、GeoLite2 等都是这种）。
//!
//! 文件可能有一百多 MB，所以不装进内存：查一次只读用到的几十小段。只有列出城市时才整个扫一遍，扫完就放掉。
//! 数据由管理员点了才去下载，自己不会联网，也不会自动更新。

use crate::fetch;
use crate::model::Region;
use crate::util::Time;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

const FILE: &str = "geo.mmdb";
/// 命令行把管理员给的文件先放到这里，再请控制器启用。
pub const UPLOAD: &str = "geo.upload";
const MARK: &[u8] = b"\xab\xcd\xefMaxMind.com";
/// 解开以后最多这么大，防止有人用很小的压缩包占满磁盘。
const MOST: u64 = 1 << 30;
const DOWNLOAD: Duration = Duration::from_secs(1800);

pub struct Geo {
    dir: PathBuf,
    db: Mutex<Option<Db>>,
    job: Mutex<Job>,
}
/// 正在进行的，或上一次的下载。
#[derive(Clone, Debug, Default, Serialize)]
pub struct Job {
    pub busy: bool,
    pub received: u64,
    pub total: Option<u64>,
    pub error: String,
}
#[derive(Serialize)]
pub struct Status {
    installed: bool,
    #[serde(rename = "type")]
    kind: String,
    cities: bool,
    built_at: Time,
    size: u64,
    /// 数据的许可要求在用到它的页面上写明来源。
    credit: Option<Credit>,
    #[serde(flatten)]
    job: Job,
}
#[derive(Serialize)]
struct Credit {
    text: &'static str,
    url: &'static str,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Geo {
    pub fn open(dir: &Path) -> Geo {
        let db = match Db::open(&dir.join(FILE)) {
            Ok(d) => Some(d),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => {
                eprintln!("地区数据库打不开，按没有处理：{e}");
                None
            }
        };
        Geo { dir: dir.into(), db: Mutex::new(db), job: Mutex::default() }
    }
    pub fn status(&self) -> Status {
        let (db, job) = (lock(&self.db), lock(&self.job).clone());
        let kind = db.as_ref().map(|d| d.kind.clone()).unwrap_or_default();
        let credit = if kind.starts_with("DBIP") {
            Some(Credit { text: "IP Geolocation by DB-IP", url: "https://db-ip.com" })
        } else if kind.starts_with("GeoLite2") {
            Some(Credit { text: "This product includes GeoLite Data created by MaxMind", url: "https://www.maxmind.com" })
        } else {
            None
        };
        Status {
            installed: db.is_some(),
            cities: db.as_ref().is_some_and(Db::cities),
            built_at: db.as_ref().map_or(Time::NEVER, |d| d.built),
            size: db.as_ref().map_or(0, |d| d.src.len),
            kind,
            credit,
            job,
        }
    }
    /// 有没有数据库；有的话，分不分城市。
    pub fn has(&self) -> Option<bool> {
        lock(&self.db).as_ref().map(Db::cities)
    }
    /// 查不到的，两项都为空。
    pub fn find(&self, ip: Option<IpAddr>) -> Region {
        let Some(ip) = ip else { return Region::default() };
        lock(&self.db).as_mut().and_then(|d| d.find(ip)).unwrap_or_default()
    }
    /// 国家代码和英文名。
    pub fn countries(&self) -> Option<Vec<(String, String)>> {
        let mut db = lock(&self.db);
        let d = db.as_mut()?;
        if d.countries.is_empty() {
            d.countries = d.scan(None).into_iter().map(|(code, x)| (code, x.0)).collect();
        }
        Some(d.countries.clone())
    }
    /// 一个国家的城市，带 GeoNames 编号；数据里没有编号时为 0。
    pub fn cities(&self, country: &str) -> Option<Vec<(String, u32)>> {
        let mut db = lock(&self.db);
        Some(db.as_mut()?.scan(Some(country)).remove(country).map(|x| x.1.into_iter().collect()).unwrap_or_default())
    }

    /// 占住位置，同时只有一个在下载或更换。
    pub fn begin(&self) -> bool {
        let mut j = lock(&self.job);
        if j.busy {
            return false;
        }
        *j = Job { busy: true, ..Job::default() };
        true
    }
    pub fn end(&self, r: &Result<(), String>) {
        let mut j = lock(&self.job);
        (j.busy, j.error) = (false, r.as_ref().err().cloned().unwrap_or_default());
    }
    /// 从 DB-IP 下载免费版。每月出一份，月初可能还没有当月的，就用上个月的。
    /// `need` 表示现有的合规检查用到了城市，只有国家的数据不能用。
    pub fn download(&self, cities: bool, need: bool) -> Result<(), String> {
        let kind = if cities { "city" } else { "country" };
        let now = Time::now().to_string();
        let (y, m): (i32, i32) = (now[..4].parse().unwrap_or(2026), now[5..7].parse().unwrap_or(1));
        let mut why = String::new();
        for (y, m) in [(y, m), if m > 1 { (y, m - 1) } else { (y - 1, 12) }] {
            let url = format!("https://download.db-ip.com/free/dbip-{kind}-lite-{y}-{m:02}.mmdb.gz");
            let (code, body) = fetch::send(&url, None, None, DOWNLOAD)?;
            if code == 200 {
                lock(&self.job).total = body.len();
                return self.adopt(Counted(body, &url, &self.job), need).map_err(|e| e.to_string());
            }
            why = format!("download.db-ip.com 答了 {code}");
        }
        Err(why)
    }
    /// 核对过内容再换上去。可以是 gzip 压缩过的。
    pub fn adopt(&self, r: impl Read, need: bool) -> io::Result<()> {
        let tmp = self.dir.join(format!("{FILE}.tmp"));
        let done = self.unpack(r, &tmp).and_then(|()| {
            let mut new = Db::open(&tmp)?;
            if new.scan(None).is_empty() {
                return Err(broken("里面没有国家"));
            }
            if need && !new.cities() {
                return Err(broken("现有的合规检查用到了城市，而它只有国家"));
            }
            let mut db = lock(&self.db);
            // 有的系统不许替换正在打开的文件。
            drop((new, db.take()));
            let moved = std::fs::rename(&tmp, self.dir.join(FILE));
            *db = Db::open(&self.dir.join(FILE)).ok();
            moved
        });
        let _ = std::fs::remove_file(&tmp);
        done
    }
    fn unpack(&self, r: impl Read, to: &Path) -> io::Result<()> {
        let mut r = BufReader::with_capacity(64 << 10, r);
        let packed = r.fill_buf()?.starts_with(&[0x1f, 0x8b]);
        let mut r: Box<dyn Read + '_> = if packed { Box::new(flate2::bufread::GzDecoder::new(r)) } else { Box::new(r) };
        let mut w = BufWriter::with_capacity(256 << 10, File::create(to)?);
        if io::copy(&mut r.by_ref().take(MOST + 1), &mut w)? > MOST {
            return Err(broken("太大了"));
        }
        w.flush()?;
        w.get_ref().sync_all()
    }
    /// 启用命令行放好的文件。
    pub fn uploaded(&self, need: bool) -> Result<(), String> {
        let at = self.dir.join(UPLOAD);
        let r = File::open(&at).and_then(|f| self.adopt(f, need)).map_err(|e| e.to_string());
        let _ = std::fs::remove_file(at);
        r
    }
}
/// 记下收了多少。读的错误说明是哪个网站，好与写盘的错误分开。
struct Counted<'a, R>(R, &'a str, &'a Mutex<Job>);
impl<R: Read> Read for Counted<'_, R> {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        let n = self.0.read(b).map_err(|e| io::Error::other(fetch::show(self.1, &e)))?;
        lock(self.2).received += n as u64;
        Ok(n)
    }
}
fn broken(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("不是能用的地区数据库：{why}"))
}

/// 按偏移读一小段。最近读的一块留着，相邻的内容不必再读盘。
struct Src {
    f: File,
    len: u64,
    buf: Vec<u8>,
    at: u64,
}
impl Src {
    /// 读出 `n` 字节，读盘时一次读 `ahead` 字节。
    fn get(&mut self, at: u64, n: usize, ahead: usize) -> Option<&[u8]> {
        let end = at.checked_add(n as u64).filter(|e| *e <= self.len)?;
        if at < self.at || end > self.at + self.buf.len() as u64 {
            self.buf.resize(usize::try_from(self.len - at).unwrap_or(usize::MAX).min(ahead.max(n)), 0);
            self.at = at;
            if self.f.seek(SeekFrom::Start(at)).and_then(|_| self.f.read_exact(&mut self.buf)).is_err() {
                self.buf.clear();
                return None;
            }
        }
        let from = (at - self.at) as usize;
        self.buf.get(from..from + n)
    }
}

const MAP: u8 = 7;
const ARRAY: u8 = 11;
const BOOL: u8 = 14;
/// 值里再套值，最多这么多层。
const DEEP: u8 = 16;

/// 一段编码过的数据，偏移都从 `base` 算起。
struct Data<'a> {
    src: &'a mut Src,
    base: u64,
}
impl Data<'_> {
    fn get(&mut self, at: u64, n: usize) -> Option<&[u8]> {
        self.src.get(self.base.checked_add(at)?, n, 4096)
    }
    fn number(&mut self, at: u64, n: usize) -> Option<u64> {
        Some(self.get(at, n)?.iter().fold(0, |x, b| x << 8 | u64::from(*b)))
    }
    /// 一个值的种类、长度、内容的位置。指针（种类 1）的“长度”是它指向的位置。
    fn head(&mut self, at: u64) -> Option<(u8, u64, u64)> {
        let c = self.number(at, 1)?;
        let (mut kind, low, mut next) = ((c >> 5) as u8, c & 31, at + 1);
        if kind == 1 {
            let n = (low >> 3) as usize + 1;
            let x = self.number(next, n)?;
            let to = match n {
                1 => (low & 7) << 8 | x,
                2 => ((low & 7) << 16 | x) + 2048,
                3 => ((low & 7) << 24 | x) + 526_336,
                _ => x,
            };
            return Some((1, to, next + n as u64));
        }
        if kind == 0 {
            kind = 7u8.saturating_add(self.number(next, 1)? as u8);
            next += 1;
        }
        let (more, plus) = [(0, 0), (1, 29), (2, 285), (3, 65_821)][low.saturating_sub(28) as usize];
        let size = if more == 0 { low } else { plus + self.number(next, more)? };
        Some((kind, size, next + more as u64))
    }
    /// 同上，遇到指针就跟过去。指针不能再指向指针。
    fn follow(&mut self, at: u64) -> Option<(u8, u64, u64)> {
        match self.head(at)? {
            (1, to, _) => self.head(to).filter(|h| h.0 != 1),
            h => Some(h),
        }
    }
    /// 跳过一个值。不跟指针，所以用时与它占的长度成正比。
    fn skip(&mut self, at: u64, deep: u8) -> Option<u64> {
        let (kind, size, next) = self.head(at)?;
        match kind {
            1 | BOOL => Some(next),
            MAP | ARRAY if deep > 0 => {
                let n = if kind == MAP { size * 2 } else { size };
                (0..n).try_fold(next, |at, _| self.skip(at, deep - 1))
            }
            2..=6 | 8..=10 | 15 => next.checked_add(size),
            _ => None,
        }
    }
    fn text(&mut self, at: u64) -> Option<String> {
        let (2, n @ 0..1024, from) = self.follow(at)? else { return None };
        String::from_utf8(self.get(from, n as usize)?.to_vec()).ok()
    }
    fn uint(&mut self, at: u64) -> Option<u64> {
        let (5 | 6 | 9, n @ 0..=8, from) = self.follow(at)? else { return None };
        self.number(from, n as usize)
    }
    /// 按键名一层层往里找，返回值的位置。
    fn field(&mut self, at: u64, path: &[&str]) -> Option<u64> {
        let Some((key, rest)) = path.split_first() else { return Some(at) };
        let (MAP, n, mut at) = self.follow(at)? else { return None };
        for _ in 0..n {
            let hit = self.text(at)? == *key;
            at = self.skip(at, 0)?;
            if hit {
                return self.field(at, rest);
            }
            at = self.skip(at, DEEP)?;
        }
        None
    }
    fn place(&mut self, at: u64) -> Option<Region> {
        let text = |d: &mut Self, p: &[&str]| d.field(at, p).and_then(|x| d.text(x));
        let country = text(self, &["country", "iso_code"])?;
        let city = text(self, &["city", "names", "en"]).unwrap_or_default();
        // DB-IP 会在城市后面用括号注明街区，策略里只比到城市。
        let city = city.split(" (").next().unwrap_or_default().trim().to_string();
        let id = |d: &mut Self, p: &[&str]| d.field(at, p).and_then(|x| d.uint(x)).and_then(|x| x.try_into().ok());
        let geoname = id(self, &["city", "geoname_id"]).unwrap_or(0);
        Some(Region { country, city, geoname })
    }
}

struct Db {
    src: Src,
    nodes: u32,
    /// 树里一条记录的位数：24、28 或 32。
    bits: u32,
    six: bool,
    /// 数据段的起止。
    data: (u64, u64),
    kind: String,
    built: Time,
    /// 第一次用到时才列出来。
    countries: Vec<(String, String)>,
}
impl Db {
    fn open(at: &Path) -> io::Result<Db> {
        let mut f = File::open(at)?;
        let len = f.metadata()?.len();
        let tail = len.min(128 << 10);
        f.seek(SeekFrom::Start(len - tail))?;
        let mut b = vec![];
        f.read_to_end(&mut b)?;
        let mark = b.windows(MARK.len()).rposition(|w| w == MARK).ok_or_else(|| broken("格式不对"))? as u64;
        let end = len - tail + mark;
        let mut src = Src { f, len, buf: vec![], at: 0 };
        let mut meta = Data { src: &mut src, base: end + MARK.len() as u64 };
        let mut uint = |k: &str| meta.field(0, &[k]).and_then(|x| meta.uint(x)).ok_or_else(|| broken("说明不全"));
        let (nodes, bits, ip, version) = (uint("node_count")?, uint("record_size")?, uint("ip_version")?, uint("binary_format_major_version")?);
        let built = Time((uint("build_epoch")? as i64).saturating_mul(1000));
        let kind = meta.field(0, &["database_type"]).and_then(|x| meta.text(x)).unwrap_or_default();
        let tree = nodes.saturating_mul(bits / 4);
        if version != 2 || !matches!(bits, 24 | 28 | 32) || !matches!(ip, 4 | 6) || nodes > u64::from(u32::MAX) || tree.saturating_add(16) > end {
            return Err(broken("版本不对"));
        }
        Ok(Db { src, nodes: nodes as u32, bits: bits as u32, six: ip == 6, data: (tree + 16, end), kind, built, countries: vec![] })
    }
    fn cities(&self) -> bool {
        self.kind.contains("City")
    }
    fn find(&mut self, ip: IpAddr) -> Option<Region> {
        let (bits, len) = match ip {
            IpAddr::V4(a) if !self.six => (u128::from(a.to_bits()) << 96, 32),
            // IPv4 放在 IPv6 树的 ::/96 里。
            IpAddr::V4(a) => (u128::from(a.to_bits()), 128),
            IpAddr::V6(_) if !self.six => return None,
            IpAddr::V6(a) => (a.to_bits(), 128),
        };
        let (mut n, size) = (0u32, u64::from(self.bits / 4));
        for i in 0..len {
            let b = self.src.get(u64::from(n) * size, size as usize, size as usize)?;
            let right = bits >> (127 - i) & 1 == 1;
            let half = b.len() / 2;
            let x = if right { &b[b.len() - half..] } else { &b[..half] };
            let x = x.iter().fold(0u32, |x, b| x << 8 | u32::from(*b));
            // 28 位的记录，最高 4 位在中间那个字节里：左边的在它的高半，右边的在低半。
            let high = if self.bits == 28 { u32::from(if right { b[3] & 15 } else { b[3] >> 4 }) << 24 } else { 0 };
            n = high | x;
            if n >= self.nodes {
                break;
            }
        }
        // 等于节点数表示没有数据。
        let at = u64::from(n).checked_sub(u64::from(self.nodes) + 16)?;
        Data { src: &mut self.src, base: self.data.0 }.place(at)
    }
    /// 把数据段从头到尾过一遍，列出国家；给了国家时连同它的城市。
    fn scan(&mut self, country: Option<&str>) -> BTreeMap<String, (String, BTreeSet<(String, u32)>)> {
        let (from, to) = self.data;
        let mut out: BTreeMap<String, (String, BTreeSet<_>)> = BTreeMap::new();
        self.src.at = u64::MAX; // 缓冲里的作废，下面一次读进整段
        if self.src.get(from, 0, (to - from) as usize).is_none() {
            return out;
        }
        let mut d = Data { src: &mut self.src, base: from };
        let mut at = 0;
        while at < to - from {
            if let Some(p) = d.place(at)
                && country.is_none_or(|c| c == p.country)
            {
                let x = out.entry(p.country).or_default();
                if x.0.is_empty() {
                    x.0 = d.field(at, &["country", "names", "en"]).and_then(|n| d.text(n)).unwrap_or_default();
                }
                if country.is_some() && !p.city.is_empty() {
                    x.1.insert((p.city, p.geoname));
                }
            }
            let Some(next) = d.skip(at, DEEP) else { break };
            at = next;
        }
        // 刚才整段都在缓冲里，放掉它。
        self.src.buf = vec![];
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sim::geo::{SAMPLE, build};
    use crate::store::tests::Temp;

    fn place(g: &Geo, ip: &str) -> (String, String, u32) {
        let p = g.find(Some(ip.parse().unwrap()));
        (p.country, p.city, p.geoname)
    }
    #[test]
    fn finds_and_lists() {
        for bits in [24, 28, 32] {
            let d = Temp::new();
            let g = Geo::open(&d.0);
            assert!(g.has().is_none() && g.countries().is_none() && g.find(Some("198.51.100.1".parse().unwrap())) == Region::default());
            g.adopt(&build("Test-City", bits, &SAMPLE)[..], true).unwrap();
            for g in [g, Geo::open(&d.0)] {
                assert_eq!(place(&g, "198.51.100.1"), ("JP".into(), "Tokyo".into(), 1_850_147));
                assert_eq!(place(&g, "198.51.100.127"), ("DE".into(), "Frankfurt am Main".into(), 0));
                assert_eq!(place(&g, "2001:db8:ffff::1"), ("JP".into(), "Osaka".into(), 1_853_909));
                for none in ["198.51.101.1", "192.168.1.1", "::1", "2001:db9::1", "255.255.255.255"] {
                    assert_eq!(place(&g, none), Default::default(), "{none}");
                }
                let codes: Vec<_> = g.countries().unwrap().into_iter().map(|c| c.0 + " " + &c.1).collect();
                assert_eq!(codes, ["CN China", "DE Germany", "JP Japan", "SG Singapore"]);
                assert_eq!(g.cities("JP").unwrap(), [("Osaka".to_string(), 1_853_909), ("Tokyo".to_string(), 1_850_147)]);
                assert_eq!((g.cities("DE").unwrap().len(), g.cities("FR").unwrap().len()), (1, 0));
                assert_eq!(place(&g, "198.51.100.200").0, "CN", "列过以后照样能查");
            }
        }
    }
    #[test]
    fn a_bad_file_leaves_the_old_one() {
        let d = Temp::new();
        let g = Geo::open(&d.0);
        let good = build("Test-City", 24, &SAMPLE);
        let pack = |b: &[u8]| {
            let mut z = flate2::write::GzEncoder::new(vec![], flate2::Compression::fast());
            z.write_all(b).unwrap();
            z.finish().unwrap()
        };
        let packed = pack(&good);
        g.adopt(&packed[..], false).unwrap();
        let country = build("Test-Country", 24, &[("198.51.100.0/24", "FR", "France", "", 0)]);
        for (bad, need) in [(&good[..good.len() - 60], false), (&packed[..packed.len() - 9], false), (b"", false), (&pack(b"no")[..], false), (&country, true)]
        {
            assert!(g.adopt(bad, need).is_err());
            assert_eq!((place(&g, "198.51.100.1").0, g.has()), ("JP".into(), Some(true)));
        }
        assert_eq!(std::fs::read_dir(&d.0).unwrap().count(), 1, "没有留下临时文件");
        g.adopt(&country[..], false).unwrap();
        assert_eq!((place(&g, "198.51.100.1").0, g.has()), ("FR".into(), Some(false)));
    }
    /// 文件坏在哪里都不能崩溃或停不下来。
    #[test]
    fn survives_any_damage() {
        let d = Temp::new();
        let good = build("Test-City", 28, &SAMPLE);
        let at = d.0.join("x");
        for i in 0..good.len() {
            for flip in [0xff, 0x20, 0x01] {
                let mut b = good.clone();
                b[i] ^= flip;
                std::fs::write(&at, &b).unwrap();
                let Ok(mut db) = Db::open(&at) else { continue };
                for ip in ["198.51.100.1", "198.51.100.70", "2001:db8::1", "10.0.0.1"] {
                    db.find(ip.parse().unwrap());
                }
                db.scan(Some("JP"));
            }
        }
    }
}
