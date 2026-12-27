//! 留在系统里、进程崩溃后不会自己消失的东西，随时记在文件里，由下一个进程接手或清除。
//!
//! 文件在进程活着时一直锁着，因此锁得上的就是崩溃留下的。`/var/run` 在重启时清空，那些东西也一样。
use super::plan::Via;
use super::table::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, Write};
use std::net::IpAddr;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use wwg_base::Prefix;

const DIR: &str = "/var/run";

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Left {
    pub routes: BTreeMap<Prefix, Via>,
    /// 被换下来的别人的路由。
    pub back: Vec<Entry>,
    /// 写在系统配置里的 DNS 设置。
    pub dns: BTreeSet<String>,
    /// 防火墙的规则集，和打开防火墙时得到的凭据。
    pub pf: BTreeMap<String, String>,
    /// 改过的内核开关原来的值。
    pub sysctl: BTreeMap<String, i32>,
}

impl Left {
    /// 每样一行。经隧道的路由会随网卡消失，不必记。
    fn text(&self) -> String {
        let gate = |g: &Option<IpAddr>| g.map_or("-".into(), |g| g.to_string());
        let route = |(p, v): (&Prefix, &Via)| match v {
            Via::Tun(_) => None,
            Via::Shut => Some(format!("route {p} shut\n")),
            Via::Here => Some(format!("route {p} here\n")),
            Via::Out(g, d) => Some(format!("route {p} {} {d}\n", gate(g))),
        };
        let mut s: String = self.routes.iter().filter_map(route).collect();
        s.extend(self.back.iter().map(|e| format!("back {} {} {}\n", e.to, gate(&e.gate), e.dev)));
        s.extend(self.dns.iter().map(|k| format!("dns {k}\n")));
        s.extend(self.pf.iter().map(|(a, t)| format!("pf {a} {t}\n")));
        s.extend(self.sysctl.iter().map(|(k, v)| format!("set {k} {v}\n")));
        s
    }
    /// 读不懂的行忽略：写到一半时崩溃，最后一行可能不完整。
    fn read(&mut self, s: &str) {
        for l in s.split_inclusive('\n').filter_map(|l| l.strip_suffix('\n')) {
            let _ = self.line(&l.split(' ').collect::<Vec<_>>());
        }
    }
    fn line(&mut self, w: &[&str]) -> Option<()> {
        let gate = |s: &str| if s == "-" { Some(None) } else { s.parse().ok().map(Some) };
        match *w {
            ["route", p, "shut"] => _ = self.routes.insert(p.parse().ok()?, Via::Shut),
            ["route", p, "here"] => _ = self.routes.insert(p.parse().ok()?, Via::Here),
            ["route", p, g, d] => _ = self.routes.insert(p.parse().ok()?, Via::Out(gate(g)?, d.parse().ok()?)),
            ["back", p, g, d] => self.back.push(Entry { to: p.parse().ok()?, gate: gate(g)?, dev: d.parse().ok()?, flags: 0 }),
            ["dns", k] => _ = self.dns.insert(k.into()),
            ["pf", a, t] => _ = self.pf.insert(a.into(), t.into()),
            ["set", k, v] => _ = self.sysctl.entry(k.into()).or_insert(v.parse().ok()?),
            _ => {}
        }
        Some(())
    }
}

/// 本进程的记录文件。
pub struct Record {
    file: File,
    path: PathBuf,
    saved: String,
}

fn path(dir: &Path, name: &str) -> PathBuf {
    dir.join(format!("wwg-{name}.state"))
}
/// 各个记录文件属于哪张网卡。
fn names(dir: &Path) -> Vec<String> {
    let all = fs::read_dir(dir).into_iter().flatten().flatten();
    all.filter_map(|f| Some(f.file_name().to_str()?.strip_prefix("wwg-")?.strip_suffix(".state")?.to_string())).collect()
}
fn open(path: &Path) -> io::Result<File> {
    OpenOptions::new().read(true).write(true).create(true).truncate(false).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(path)
}

impl Record {
    /// 占用这张网卡的记录，并接手所有已经不在的进程留下的。
    pub fn open(name: &str) -> io::Result<(Record, Left)> {
        Record::open_in(Path::new(DIR), name)
    }
    fn open_in(dir: &Path, name: &str) -> io::Result<(Record, Left)> {
        let (path, mut left) = (path(dir, name), Left::default());
        let mut file = open(&path)?;
        // 别的进程查看它是否还活着时，会锁住一瞬间。
        let mut tries = 0;
        while let Err(e) = file.try_lock() {
            tries += 1;
            if tries > 20 {
                return Err(crate::explain(format!("{} 正被另一个进程使用", path.display()), e.into()));
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let mut s = String::new();
        file.read_to_string(&mut s)?;
        left.read(&s);
        let mut r = Record { file, path, saved: s };
        for other in names(dir).iter().filter(|n| *n != name) {
            let p = self::path(dir, other);
            let Ok(mut f) = open(&p) else { continue };
            if f.try_lock().is_ok() {
                let mut s = String::new();
                f.read_to_string(&mut s)?;
                left.read(&s);
                r.save(&left)?; // 先记到自己这里，再删
                fs::remove_file(p)?;
            }
        }
        Ok((r, left))
    }
    /// 没有变化时什么也不做。
    pub fn save(&mut self, left: &Left) -> io::Result<()> {
        let s = left.text();
        if s != self.saved {
            self.file.rewind()?;
            self.file.write_all(s.as_bytes())?;
            self.file.set_len(s.len() as u64)?;
            self.saved = s;
        }
        Ok(())
    }
    /// 什么都没有留下时，文件也不留。
    pub fn close(&mut self) {
        if self.saved.is_empty() {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// 别的还在运行的实例的网卡。
pub fn alive(except: &str) -> Vec<String> {
    let busy = |n: &String| File::open(path(Path::new(DIR), n)).is_ok_and(|f| matches!(f.try_lock_shared(), Err(fs::TryLockError::WouldBlock)));
    names(Path::new(DIR)).into_iter().filter(|n| n != except).filter(busy).collect()
}

/// 不经隧道时，各网段从哪张网卡（编号）出去，含默认路由；交给承载使用。tun 是本隧道的网卡名。
///
/// 别的 WWG 实例的隧道也不算：承载走了进去，两条隧道会互相套住。本机自己的地址编号为 0，由系统在内部送达。
#[cfg(target_os = "macos")]
pub fn paths(tun: &str) -> Vec<(Prefix, u32)> {
    let ours: Vec<u32> = alive(tun).iter().map(|n| index(n)).chain([index(tun), index("lo0")]).collect();
    let all = super::route::dump().unwrap_or_default().into_iter();
    let out = all.filter(|e| !e.scoped() && !e.dead() && !ours.contains(&e.dev)).map(|e| (e.to, e.dev));
    let own = crate::addresses().into_iter().filter(|a| !ours.contains(&index(&a.0))).map(|a| (Prefix::host(a.1), 0));
    own.chain(out).collect()
}
/// 网卡编号，没有时为 0。
#[cfg(target_os = "macos")]
pub fn index(name: &str) -> u32 {
    // 安全性：只读取以零结尾的名字。
    std::ffi::CString::new(name).map_or(0, |n| unsafe { libc::if_nametoindex(n.as_ptr()) })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Left {
        let ip = |s: &str| Some(s.parse().unwrap());
        let routes = [("0.0.0.0/1", Via::Shut), ("5.5.0.0/16", Via::Out(ip("192.168.1.1"), 4)), ("fd00::/8", Via::Out(None, 5)), ("100.64.0.2/32", Via::Here)];
        Left {
            routes: routes.map(|(p, v)| (p.parse().unwrap(), v)).into(),
            back: vec![Entry { to: "8.8.8.8".parse().unwrap(), gate: ip("192.168.1.66"), dev: 4, flags: 0 }],
            dns: ["State:/Network/Service/wwg-utun7/DNS".to_string()].into(),
            pf: [("com.apple/wwg-utun7".to_string(), "123".to_string())].into(),
            sysctl: [("net.inet.ip.forwarding".to_string(), 0)].into(),
        }
    }
    #[test]
    fn reads_what_it_writes() {
        let (a, mut b) = (sample(), Left::default());
        b.read(&a.text());
        assert_eq!(a, b);
        let mut half = Left::default();
        half.read(&a.text()[..a.text().len() - 3]);
        assert!(half.sysctl.is_empty() && half.routes == a.routes);
        let mut c = sample();
        c.routes.insert("1.0.0.0/8".parse().unwrap(), Via::Tun(None));
        assert_eq!(c.text(), a.text());
    }
    #[test]
    fn takes_over_from_the_dead() {
        let dir = std::env::temp_dir().join(format!("wwg-left-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let (mut a, left) = Record::open_in(&dir, "utun7").unwrap();
        assert_eq!(left, Left::default());
        a.save(&sample()).unwrap();
        // 还活着的不动
        let (mut b, left) = Record::open_in(&dir, "utun8").unwrap();
        assert_eq!(left, Left::default());
        assert!(Record::open_in(&dir, "utun7").is_err());
        drop(a);
        b.close();
        let (mut b, left) = Record::open_in(&dir, "utun8").unwrap();
        assert_eq!((left, names(&dir)), (sample(), vec!["utun8".to_string()]));
        b.save(&Left::default()).unwrap();
        b.close();
        assert!(names(&dir).is_empty());
        fs::remove_dir_all(dir).unwrap();
    }
}
