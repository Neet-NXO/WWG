//! DNS：有 systemd-resolved 时只设置本网卡，否则改写 /etc/resolv.conf。
use crate::cmd::{exists, run};
use std::fs;
use std::io::{self, Write};
use std::net::IpAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

const CONF: &str = "/etc/resolv.conf";
/// 写在自己生成的文件开头，后面是网卡名。
const MARK: &str = "# 由 wwg 写入，退出时还原。网卡 ";

fn backup(tag: &str) -> String {
    format!("{CONF}.wwg-{tag}")
}
/// resolv.conf 或某个备份是哪个实例写的。
fn owner(path: &str) -> Option<String> {
    let s = fs::read_to_string(path).ok()?;
    s.lines().next()?.strip_prefix(MARK).map(str::to_string)
}

/// 还原 tag 改过的 resolv.conf。期间被别的程序改写过时，保留新的内容。
fn restore(tag: &str) -> io::Result<()> {
    let bak = backup(tag);
    let saved = fs::symlink_metadata(&bak).is_ok();
    if owner(CONF).as_deref() != Some(tag) {
        // 后来又有别的实例改写过时，它的备份是本实例写的内容。换成本实例的备份，它退出时才能还原到最初。
        let all = fs::read_dir("/etc").into_iter().flatten().flatten().map(|e| e.path().to_string_lossy().into_owned());
        let above = all.filter(|p| p.starts_with(&backup("")) && *p != bak).find(|p| owner(p).as_deref() == Some(tag));
        return match (saved, above) {
            (true, Some(p)) => fs::rename(bak, p),
            (false, Some(p)) => fs::remove_file(p),
            (true, None) => fs::remove_file(bak),
            (false, None) => Ok(()),
        };
    }
    if !saved {
        return fs::remove_file(CONF); // 原来就没有这个文件
    }
    // 容器里 resolv.conf 常是绑定挂载，不能换掉，只能改内容。
    if !pinned() && fs::rename(&bak, CONF).is_ok() {
        return Ok(());
    }
    overwrite(CONF, &fs::read(&bak)?)?;
    fs::remove_file(&bak)
}
/// 就地改写。先写后截短，不先清空：别的程序随时可能来读，读到空文件就以为没有 DNS 服务器。
fn overwrite(path: impl AsRef<Path>, b: &[u8]) -> io::Result<()> {
    let mut f = fs::OpenOptions::new().write(true).open(path)?;
    f.write_all(b)?;
    f.set_len(b.len() as u64)
}
/// CONF 是符号链接，指向的文件又是单独挂载的：`ip netns exec` 遇到 systemd-resolved 的链接时就这样做。
/// 换掉链接改到的是外面共用的 /etc，只能改内容。
fn pinned() -> bool {
    let Ok(real) = fs::canonicalize(CONF) else { return false };
    let mounts = || fs::read_to_string("/proc/thread-self/mountinfo").unwrap_or_default();
    real != Path::new(CONF) && mounts().lines().any(|l| l.split(' ').nth(4).is_some_and(|p| Path::new(p) == real))
}

/// 解析交给 systemd-resolved，而且它正在运行。看内容而不是看链接指向哪里：另一个网络命名空间里的文件可能是换过的。
fn resolved() -> bool {
    let stub = |l: &str| l.split_whitespace().eq(["nameserver", "127.0.0.53"]);
    Path::new("/run/systemd/resolve").is_dir() && fs::read_to_string(CONF).is_ok_and(|s| s.lines().any(stub)) && exists("resolvectl")
}

/// 搜索域来自控制器，会写进配置文件和命令行。
pub fn check_domain(d: &str) -> bool {
    // 有一个不合法，resolvectl 就会拒绝整张表，所以每一段的长度也要核对。
    let label = |l: &str| (1..=63).contains(&l.len()) && l.bytes().all(|c| c.is_ascii_alphanumeric() || b"-_".contains(&c));
    d.len() <= 253 && !d.starts_with('-') && d.strip_suffix('.').unwrap_or(d).split('.').all(label)
}

pub struct Dns {
    tag: String,
    /// 已经生效的设置：用 resolvectl 时为 None，改文件时为文件内容。
    done: Option<Option<String>>,
    want: (Vec<IpAddr>, Vec<String>, Vec<String>, bool),
}
impl Dns {
    /// 先还原崩溃时没来得及还原的：网卡刚建好，与它同名的一定是上次留下的；其余的看实例还在不在。
    pub fn new(tag: String) -> io::Result<Dns> {
        restore(&tag)?;
        // 可能有几个实例先后改写过。每还原一次就用掉一个备份，因此一定会结束。
        while let Some(o) = owner(CONF).filter(|o| super::gone(o)) {
            restore(&o)?;
        }
        Ok(Dns { tag, done: None, want: Default::default() })
    }
    /// all：全部查询都交给 servers，不再问原来的服务器；否则只有 search 和 split 里的域名。
    pub fn apply(&mut self, name: &str, servers: &[IpAddr], search: &[String], split: &[String], all: bool) -> io::Result<()> {
        if servers.is_empty() {
            let r = match self.done.take() {
                Some(None) => run("resolvectl", &["revert", name], "").map(drop),
                Some(Some(_)) => restore(&self.tag),
                None => Ok(()),
            };
            self.want = Default::default();
            return r;
        }
        let want = (servers.to_vec(), search.to_vec(), split.to_vec(), all);
        // 文件可能已被 DHCP 之类的程序改回去，那就再写一次。
        let kept = match &self.done {
            Some(Some(text)) => fs::read_to_string(CONF).is_ok_and(|s| s == *text),
            d => d.is_some(),
        };
        if kept && self.want == want {
            return Ok(());
        }
        if self.done.is_none() && resolved() {
            self.done = Some(None);
        }
        if self.done == Some(None) {
            resolvectl(name, servers, search, split, all)?;
        } else {
            restore(&self.tag)?;
            self.done = Some(Some(write(&self.tag, servers, search, all)?));
        }
        self.want = want;
        Ok(())
    }
}

fn resolvectl(name: &str, servers: &[IpAddr], search: &[String], split: &[String], all: bool) -> io::Result<()> {
    let ips: Vec<String> = servers.iter().map(|a| a.to_string()).collect();
    let call = |verb: &str, args: Vec<&str>| run("resolvectl", &[&[verb, name], &args[..]].concat(), "");
    call("dns", ips.iter().map(|s| &s[..]).collect())?;
    // 前面带 ~ 的只用来决定交给谁，不用作搜索域。
    let only: Vec<String> = split.iter().filter(|d| !search.contains(d)).map(|d| format!("~{d}")).chain(all.then(|| "~.".into())).collect();
    call("domain", search.iter().chain(&only).map(|s| &s[..]).collect())?;
    if !split.is_empty() {
        // 自己答的没有签名，也不加密；全局要求这两样时，按本网卡的设置放宽。版本太旧没有这两项的，不影响使用。
        let _ = (call("dnssec", vec!["no"]), call("dnsovertls", vec!["no"]));
    }
    call("default-route", vec![if all { "yes" } else { "no" }]).map(drop)
}

/// 备份并改写，返回写入的内容。
fn write(tag: &str, servers: &[IpAddr], search: &[String], all: bool) -> io::Result<String> {
    let old = if all { String::new() } else { fs::read_to_string(CONF).unwrap_or_default() };
    let mut s = format!("{MARK}{tag}\n");
    servers.iter().for_each(|a| s += &format!("nameserver {a}\n"));
    // 这种文件不能按域名分流。原来的服务器排在后面，隧道不通时仍能解析；原来的搜索域和选项照旧。
    let (mut search, mut rest) = (search.iter().map(|d| &d[..]).collect::<Vec<_>>(), String::new());
    for l in old.lines() {
        let mut words = l.split_whitespace();
        match words.next() {
            Some("search" | "domain") => words.for_each(|d| {
                if !search.contains(&d) {
                    search.push(d)
                }
            }),
            Some("nameserver" | "options" | "sortlist") => rest += &format!("{l}\n"),
            _ => {}
        }
    }
    if !search.is_empty() {
        s += &format!("search {}\n", search.join(" "));
    }
    s += &rest;
    let put = |path: &str| {
        fs::write(path, &s)?;
        // 服务常以 umask 077 运行，而所有用户的程序都要读这个文件。
        fs::set_permissions(path, fs::Permissions::from_mode(0o644))
    };
    if fs::symlink_metadata(CONF).is_err() {
        return put(CONF).map(|()| s);
    }
    let (bak, new) = (backup(tag), format!("/etc/.resolv.conf.wwg-{tag}"));
    // 用硬链接备份，再原子地换上新文件：原来是符号链接时也原样保留，任何时刻崩溃都不会缺文件。
    let swap = || put(&new).and_then(|()| fs::hard_link(CONF, &bak)).and_then(|()| fs::rename(&new, CONF));
    if pinned() || swap().is_err() {
        let _ = (fs::remove_file(&new), fs::remove_file(&bak));
        fs::copy(CONF, &bak)?;
        if let Err(e) = overwrite(CONF, s.as_bytes()) {
            // 磁盘写满时原文件可能只改了一半。能恢复原样才删掉备份。
            let old = fs::read(&bak)?;
            let _ = overwrite(CONF, &old);
            if fs::read(CONF)? == old {
                fs::remove_file(&bak)?;
            }
            return Err(e);
        }
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_looks_empty() {
        let p = std::env::temp_dir().join(format!("wwg-resolv-{}", std::process::id()));
        let all = ["nameserver 100.64.0.1\nsearch wwg.example\n", "nameserver 1.1.1.1\n"];
        fs::write(&p, all[0]).unwrap();
        std::thread::scope(|s| {
            let t = s.spawn(|| (0..3000).for_each(|i| overwrite(&p, all[i % 2].as_bytes()).unwrap()));
            while !t.is_finished() {
                let s = fs::read_to_string(&p).unwrap();
                assert!(s.starts_with("nameserver 1"), "{s:?}");
            }
        });
        assert_eq!(fs::read_to_string(&p).unwrap(), all[1]);
        fs::remove_file(p).unwrap();
    }

    #[test]
    fn domains() {
        for d in ["corp.example", "a", "_x.lan", "xn--fiq228c.cn", "a.b."] {
            assert!(super::check_domain(d), "{d}");
        }
        for d in ["", "-x", ".x", "a b", "a\nnameserver 1.1.1.1", "~.", ".", "a..b", &"a".repeat(64), &"a.".repeat(127)] {
            assert!(!super::check_domain(d), "{d}");
        }
    }
}
