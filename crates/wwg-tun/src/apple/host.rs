//! 照 [`NetConf`] 改本机的网络。
use super::left::{Left, Record, index};
use super::pf::{self, Nic};
use super::plan::{Via, plan};
use super::route::{Routes, dump};
use super::table::Entry;
use super::{dns, left};
use crate::cmd::{output, run};
use crate::net::Errors;
use crate::{NetConf, addrs};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::IpAddr;
use std::time::{Duration, Instant};
use wwg_base::{Prefix, is_public};

/// 防火墙规则要运行命令才看得到，隔这么久再看一次。
const LOOK: Duration = Duration::from_secs(20);
const FORWARD: [&str; 2] = ["net.inet.ip.forwarding", "net.inet6.ip6.forwarding"];

/// 已经生效的状态。
pub struct Host {
    name: String,
    dev: u32,
    mtu: u16,
    addrs: Vec<Prefix>,
    left: Left,
    record: Record,
    routes: Routes,
    /// 只对隧道网卡有效的默认路由。
    bound: BTreeSet<Prefix>,
    /// 已经写入的 DNS 设置。
    dns: BTreeMap<String, String>,
    /// 已经装上的防火墙规则，和上次查看的时间。
    pf: (String, Option<Instant>),
}

/// 清除已经不在的进程留在本机的路由、防火墙规则和 DNS 设置。
pub fn clean() -> io::Result<()> {
    let mut h = Host::new("clean")?;
    let r = h.apply(&NetConf::default());
    h.record.close();
    r
}

impl Drop for Host {
    fn drop(&mut self) {
        self.record.close();
    }
}

impl Host {
    /// 顺便接手上次崩溃留下的；要等第一次 apply 时才换掉，中间没有空档。
    pub fn new(name: &str) -> io::Result<Host> {
        let (record, left) = Record::open(name)?;
        let routes = Routes::open()?;
        let none = (String::new(), None);
        Ok(Host { name: name.into(), dev: index(name), mtu: 0, addrs: vec![], left, record, routes, bound: BTreeSet::new(), dns: BTreeMap::new(), pf: none })
    }
    pub fn apply(&mut self, c: &NetConf) -> io::Result<()> {
        let mut err = Errors::default();
        if !c.lend.is_empty() {
            let e = io::Error::new(io::ErrorKind::Unsupported, "macOS 上不能把本机的公网地址借给别的成员");
            err.note("借出地址", io::Result::<()>::Err(e));
        }
        if c.mtu != 0 && c.mtu != self.mtu && err.note("设置 MTU", run("ifconfig", &[&self.name, "mtu", &c.mtu.to_string()], "")) {
            self.mtu = c.mtu;
        }
        self.addresses(c, &mut err);
        if let Some(others) = self.route(c, &mut err) {
            self.forward(c, &others, &mut err);
        }
        self.resolver(c, &mut err);
        err.note("保存记录", self.record.save(&self.left));
        err.done()
    }

    fn address(&self, add: bool, a: &Prefix) -> io::Result<()> {
        let (ip, len) = (a.addr.to_string(), a.len.to_string());
        let args = match (a.is_ipv4(), add) {
            (true, true) => {
                let mask = u32::MAX.checked_shl(32 - a.len as u32).unwrap_or(0);
                vec!["inet".into(), ip.clone(), ip, "netmask".into(), format!("{mask:#x}"), "alias".into()]
            }
            (true, false) => vec!["inet".into(), ip, "-alias".into()],
            (false, true) => vec!["inet6".into(), ip, "prefixlen".into(), len, "alias".into()],
            (false, false) => vec!["inet6".into(), ip, "-alias".into()],
        };
        let args: Vec<&str> = [&self.name[..]].into_iter().chain(args.iter().map(|s| &s[..])).collect();
        run("ifconfig", &args, "").map(drop)
    }
    fn addresses(&mut self, c: &NetConf, err: &mut Errors) {
        let want: Vec<Prefix> = c.addrs.iter().copied().chain(c.borrow.iter().map(|a| Prefix::host(*a))).collect();
        let old = std::mem::take(&mut self.addrs);
        let (keep, gone): (Vec<_>, Vec<_>) = old.into_iter().partition(|a| want.contains(a));
        for a in gone {
            err.note(format!("删除地址 {a}"), self.address(false, &a));
        }
        self.addrs = keep;
        for a in want {
            if !self.addrs.contains(&a) && err.note(format!("添加地址 {a}"), self.address(true, &a)) {
                self.addrs.push(a);
            }
        }
    }

    /// 返回系统里别人的路由。
    fn route(&mut self, c: &NetConf, err: &mut Errors) -> Option<Vec<Entry>> {
        let table = dump();
        let Ok(table) = table else {
            err.note("读取路由表", table);
            return None;
        };
        let dev = self.dev;
        let (scoped, flat): (Vec<Entry>, Vec<Entry>) = table.into_iter().partition(Entry::scoped);
        let old = std::mem::take(&mut self.left.routes);
        let ours = |e: &Entry| e.dev == dev || old.get(&e.to).is_some_and(|v| e.is(v, dev));
        let mut others: Vec<Entry> = flat.iter().filter(|e| !ours(e)).copied().collect();
        // 换下来的路由，要是所在的网络已经不在了，或者别人又加了回来，就不用放回去。
        let near = |e: &Entry, a: IpAddr| e.gate.is_none() && !e.to.is_default() && e.to.contains(a);
        self.left.back.retain(|b| b.gate.is_some_and(|g| others.iter().any(|e| e.dev == b.dev && near(e, g))) && !others.iter().any(|e| e.to == b.to));
        others.extend(&self.left.back);
        let want = plan(c, &others);

        // 先记下来再动手：中途崩溃时，下一个进程才知道有哪些。
        self.left.routes = old.clone();
        self.left.routes.extend(want.routes.iter().map(|(p, v)| (*p, *v)));
        let have: BTreeMap<Prefix, Entry> = flat.iter().map(|e| (e.to, *e)).collect();
        let changed = |p: &Prefix, v: &Via| old.get(p) != Some(v) || !have.get(p).is_some_and(|e| e.is(v, dev));
        let new: Vec<(Prefix, Via)> = want.routes.iter().filter(|(p, v)| changed(p, v)).map(|(p, v)| (*p, *v)).collect();
        for (p, _) in &new {
            // 单个地址的，只能把别人的换下来。
            if let Some(e) = have.get(p).filter(|e| !ours(e)) {
                self.left.back.push(*e);
            }
        }
        if !new.is_empty() {
            err.note("保存记录", self.record.save(&self.left));
        }
        for (p, via) in &new {
            if let Some(e) = have.get(p) {
                err.note(format!("替换路由 {p}"), self.routes.delete(p, &Via::Out(e.gate, e.dev), dev, false));
            } else if *via == Via::Here {
                // 系统自己加的 IPv6 本机路由算作邻居表项，不在读出来的表里。
                err.note(format!("替换路由 {p}"), self.routes.delete(p, via, dev, false));
            }
            if !err.note(format!("添加路由 {p}"), self.routes.add(p, via, dev, false)) {
                self.left.routes.remove(p);
            }
        }
        for (p, via) in old.iter().filter(|(p, _)| !want.routes.contains_key(p)) {
            let ours = have.get(p).is_some_and(|e| e.is(via, dev));
            if !ours || err.note(format!("删除路由 {p}"), self.routes.delete(p, via, dev, false)) {
                self.left.routes.remove(p);
            }
        }
        let (put, back) = std::mem::take(&mut self.left.back).into_iter().partition(|b| !want.routes.contains_key(&b.to));
        self.left.back = back;
        let put: Vec<Entry> = put;
        for e in put {
            err.note(format!("恢复路由 {}", e.to), self.routes.add(&e.to, &Via::Out(e.gate, e.dev), dev, false));
        }

        self.bound.retain(|p| scoped.iter().any(|e| e.dev == dev && e.to == *p));
        for p in self.bound.difference(&want.bound) {
            err.note("删除本网卡的默认路由", self.routes.delete(p, &Via::Tun(None), dev, true));
        }
        self.bound.retain(|p| want.bound.contains(p));
        for p in &want.bound {
            if !self.bound.contains(p) && err.note("添加本网卡的默认路由", self.routes.add(p, &Via::Tun(None), dev, true)) {
                self.bound.insert(*p);
            }
        }
        Some(others)
    }

    /// 转发开关、地址伪装和防火墙规则。
    fn forward(&mut self, c: &NetConf, others: &[Entry], err: &mut Errors) {
        let six = |v6: bool| {
            // 本机没有 IPv6 时，不必为默认路由打开。
            let up = others.iter().any(|e| e.to.is_default() && e.to.is_ipv4() != v6);
            c.forward.iter().any(|f| f.to.is_ipv4() != v6 && (up || !f.to.is_default()))
        };
        // 还有别的实例在运行时，开关留给它。
        let shared = || !left::alive(&self.name).is_empty();
        for (key, on) in FORWARD.iter().zip([false, true].map(six)) {
            let now = sysctl(key, None);
            if on && !matches!(now, Ok(1)) && err.note("打开转发", now.and_then(|old| sysctl(key, Some(1)).map(|_| old))) {
                self.left.sysctl.entry(key.to_string()).or_insert(0);
            } else if !on && self.left.sysctl.contains_key(*key) && (shared() || err.note("关闭转发", sysctl(key, Some(0)))) {
                self.left.sysctl.remove(*key);
            }
        }

        let anchor = pf::anchor(&self.name);
        let gone: Vec<String> = self.left.pf.keys().filter(|a| **a != anchor || c.forward.is_empty()).cloned().collect();
        for a in gone {
            let r = run("pfctl", &["-a", &a, "-F", "all"], "").and_then(|_| run("pfctl", &["-X", &self.left.pf[&a]], ""));
            if err.note("清除防火墙规则", r) {
                self.left.pf.remove(&a);
                self.pf = (String::new(), None);
            }
        }
        if c.forward.is_empty() {
            return;
        }
        let rules = pf::rules(&self.name, c, &self.nics(others));
        if rules == self.pf.0 && self.pf.1.is_some_and(|t| t.elapsed() < LOOK) {
            return;
        }
        let r = self.filter(&anchor, &rules);
        self.pf = if err.note("设置防火墙规则", r) { (rules, Some(Instant::now())) } else { (String::new(), None) };
    }
    fn filter(&mut self, anchor: &str, rules: &str) -> io::Result<()> {
        // 主规则里要引用 com.apple/*，我们的规则才起作用；/etc/pf.conf 里原来就有，只是可能还没有装入。
        let hooked =
            || io::Result::Ok(run("pfctl", &["-s", "rules"], "")?.contains("\"com.apple/*\"") && run("pfctl", &["-s", "nat"], "")?.contains("\"com.apple/*\""));
        if !hooked()? {
            run("pfctl", &["-f", "/etc/pf.conf"], "")?;
            if !hooked()? {
                return Err(io::Error::other("/etc/pf.conf 里没有引用 com.apple/*，本机不能替别的成员转发"));
            }
        }
        if !self.left.pf.contains_key(anchor) {
            let (out, note) = output("pfctl", &["-E"], "")?;
            let token = [out, note].concat().lines().find_map(|l| Some(l.split_once("Token : ")?.1.trim().to_string()));
            self.left.pf.insert(anchor.into(), token.ok_or_else(|| io::Error::other("pfctl -E 没有给出凭据"))?);
        }
        if self.pf.0 != rules || run("pfctl", &["-a", anchor, "-s", "rules"], "")?.is_empty() {
            run("pfctl", &["-a", anchor, "-f", "-"], rules)?;
        }
        Ok(())
    }
    fn nics(&self, others: &[Entry]) -> Vec<Nic> {
        let used: BTreeSet<u32> = others.iter().filter(|e| !e.dead()).map(|e| e.dev).collect();
        let mut out: Vec<Nic> = vec![];
        for (name, ip, len) in addrs::addresses() {
            if name == self.name || !used.contains(&index(&name)) {
                continue;
            }
            let at = out.iter().position(|n| n.name == name).unwrap_or_else(|| {
                out.push(Nic { name, ..Default::default() });
                out.len() - 1
            });
            out[at].near.push(Prefix::new(ip, len));
            if ip.is_ipv6() && is_public(ip) {
                out[at].global.get_or_insert(ip);
            }
        }
        out
    }

    fn resolver(&mut self, c: &NetConf, err: &mut Errors) {
        let want: BTreeMap<String, String> = dns::wanted(&self.name, c).into_iter().collect();
        let gone: Vec<&String> = self.left.dns.iter().filter(|k| !want.contains_key(*k)).collect();
        if want == self.dns && gone.is_empty() {
            return;
        }
        let script = want.values().cloned().chain(gone.iter().map(|k| format!("remove {k}\n"))).collect::<String>();
        self.left.dns.extend(want.keys().cloned());
        err.note("保存记录", self.record.save(&self.left));
        // scutil 出错时也返回 0，只在输出里说明。
        let r = run("scutil", &[], &script).and_then(|s| {
            let s = s.trim();
            if s.is_empty() || s == "No such key" { Ok(()) } else { Err(io::Error::other(s.to_string())) }
        });
        if err.note("设置 DNS", r) {
            self.left.dns = want.keys().cloned().collect();
            self.dns = want;
        }
    }
}

/// 读一个整数开关；写了 new 时同时改掉。
fn sysctl(key: &str, new: Option<i32>) -> io::Result<i32> {
    let key = std::ffi::CString::new(key)?;
    let (mut old, mut n) = (0i32, size_of::<i32>());
    let v = new.as_ref().map_or(std::ptr::null(), std::ptr::from_ref);
    // 安全性：old、new 都是 i32，长度与之一致。
    let r = unsafe { libc::sysctlbyname(key.as_ptr(), (&raw mut old).cast(), &mut n, v.cast_mut().cast(), if new.is_some() { size_of::<i32>() } else { 0 }) };
    if r == 0 { Ok(old) } else { Err(io::Error::last_os_error()) }
}
