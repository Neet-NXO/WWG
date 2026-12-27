//! 借给别的成员的地址：让内核把发往它们的包转发进隧道，而不是交给本机；网关来问这个地址是谁的，由本机代答。
//!
//! 这些地址常常就配在本机的网卡上。不去删它们：删掉主地址会连带删掉同网段的其他地址，一张网卡删光了还会丢掉默认路由。
//! 只撤下 local 表里说“这是本机”的那条路由，归还时再补上，配置网卡的程序看不出变化。
//! 网卡上有几个 IPv6 地址时，本机自己上网用哪一个由内核挑，与 local 路由无关；借出期间把首选期限设为 0，它就不会被挑中。
//!
//! 做过的事先记在 /run/wwg-<实例>.lend 里，每行是地址、网卡编号、有没有撤下路由、有没有改过期限；崩溃之后，下次启动时据此还原。
use super::netlink::{Msg, Netlink, find, u32_at};
use crate::addrs::addresses;
use crate::net::Errors;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket};
use std::os::fd::AsRawFd;
use wwg_base::Prefix;

#[derive(Clone, Copy, Debug, PartialEq)]
struct Item {
    ip: IpAddr,
    /// 在哪张网卡上代答。
    dev: u32,
    /// 地址就配在这张网卡上，它的 local 路由已经撤下。
    own: bool,
    /// 本来可以被挑作来源，已经改成不会。
    idle: bool,
}

/// 借出的地址，与记录文件的内容相同。
pub struct Lend {
    file: String,
    items: Vec<Item>,
}

pub fn file(tag: &str) -> String {
    format!("/run/wwg-{tag}.lend")
}

fn family(ip: IpAddr) -> u8 {
    if ip.is_ipv4() { libc::AF_INET as u8 } else { libc::AF_INET6 as u8 }
}
fn octets(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(a) => a.octets().to_vec(),
        IpAddr::V6(a) => a.octets().to_vec(),
    }
}
/// 要删的已经没有了，不算错误。
fn gone(r: io::Result<()>) -> io::Result<()> {
    r.or_else(|e| if matches!(e.raw_os_error(), Some(libc::ESRCH | libc::ENOENT | libc::ENODEV)) { Ok(()) } else { Err(e) })
}

/// 加上或撤下“这个地址属于本机”的路由。内核在配地址时加的就是这一条。
fn set_local(nl: &mut Netlink, i: &Item, add: bool) -> io::Result<()> {
    let ip = octets(i.ip);
    // rtmsg：族、目的长度、来源长度、tos、表、来源、范围、类型、标志。
    let scope = if i.ip.is_ipv4() { libc::RT_SCOPE_HOST } else { libc::RT_SCOPE_UNIVERSE };
    let from = if add { libc::RTPROT_KERNEL } else { libc::RTPROT_UNSPEC };
    let head = [family(i.ip), 8 * ip.len() as u8, 0, 0, libc::RT_TABLE_LOCAL, from, scope, libc::RTN_LOCAL, 0, 0, 0, 0];
    let (cmd, flags) = if add { (libc::RTM_NEWROUTE, libc::NLM_F_CREATE | libc::NLM_F_REPLACE) } else { (libc::RTM_DELROUTE, 0) };
    let mut m = Msg::new(cmd, flags, &head).attr(libc::RTA_DST, &ip).u32(libc::RTA_OIF, i.dev);
    if add && i.ip.is_ipv4() {
        m = m.attr(libc::RTA_PREFSRC, &octets(primary(nl, i)));
    }
    let r = nl.send(m);
    if add { r } else { gone(r) }
}
/// 开始或停止代答。
fn set_proxy(nl: &mut Netlink, i: &Item, add: bool) -> io::Result<()> {
    // ndmsg：族、两处填充、网卡、状态、标志、类型。
    let head = [&[family(i.ip), 0, 0, 0][..], &i.dev.to_ne_bytes(), &libc::NUD_PERMANENT.to_ne_bytes(), &[libc::NTF_PROXY, 0]].concat();
    let (cmd, flags) = if add { (libc::RTM_NEWNEIGH, libc::NLM_F_CREATE | libc::NLM_F_REPLACE) } else { (libc::RTM_DELNEIGH, 0) };
    let r = nl.send(Msg::new(cmd, flags, &head).attr(libc::NDA_DST, &octets(i.ip)));
    if add { r } else { gone(r) }
}
/// 网卡上的一个 IPv6 地址，原样写回去所需的内容。
struct Config {
    head: Vec<u8>,
    more: Vec<(u16, Vec<u8>)>,
    /// 首选期限和有效期限（秒）。
    life: [u32; 2],
}
impl Config {
    fn get(nl: &mut Netlink, i: &Item) -> io::Result<Option<Config>> {
        let mut found = None;
        nl.dump(Msg::new(libc::RTM_GETADDR, 0, &[family(i.ip), 0, 0, 0, 0, 0, 0, 0]), |b| {
            let get = |kind| find(b.get(8..).unwrap_or(&[]), kind).map(<[u8]>::to_vec);
            if u32_at(b, 4) == Some(i.dev) && get(libc::IFA_ADDRESS) == Some(octets(i.ip)) {
                let more = [libc::IFA_ADDRESS, libc::IFA_FLAGS, IFA_RT_PRIORITY, IFA_PROTO].into_iter().filter_map(|k| Some((k, get(k)?)));
                let life = get(libc::IFA_CACHEINFO).and_then(|c| Some([u32_at(&c, 0)?, u32_at(&c, 4)?]));
                found = life.map(|life| Config { head: b[..8].to_vec(), more: more.collect(), life });
            }
        })?;
        Ok(found)
    }
    fn msg(&self, cmd: u16, flags: i32) -> Msg {
        let life = [self.life[0], self.life[1], 0, 0].map(u32::to_ne_bytes).concat();
        let m = Msg::new(cmd, flags, &self.head).attr(libc::IFA_CACHEINFO, &life);
        self.more.iter().fold(m, |m, (k, v)| m.attr(*k, v))
    }
}
/// 本机自己往外连时，不许内核挑这个 IPv6 地址作来源。
fn hide(nl: &mut Netlink, i: &Item) -> io::Result<()> {
    match Config::get(nl, i)? {
        // 已经是这样就不要再写：每写一次，内核都通知“地址变了”，本程序又会再来核对一遍。
        Some(mut c) if c.life[0] != 0 => {
            c.life[0] = 0;
            nl.send(c.msg(libc::RTM_NEWADDR, libc::NLM_F_REPLACE))
        }
        _ => Ok(()),
    }
}
/// 让内核重新登记这个 IPv6 地址，local 路由随之回来。那条路由的优先级是 0，用户程序自己加不出来；
/// 用别的优先级加，管理员以后删掉地址时它会留在那里。删掉一个 IPv6 地址不影响网卡上的其他地址和默认路由。
fn renew(nl: &mut Netlink, i: &Item) -> io::Result<()> {
    let Some(mut c) = Config::get(nl, i)? else { return Ok(()) };
    if i.idle {
        c.life[0] = c.life[1];
    }
    nl.send(c.msg(libc::RTM_DELADDR, 0))?;
    let add = |nl: &mut Netlink| nl.send(c.msg(libc::RTM_NEWADDR, libc::NLM_F_CREATE | libc::NLM_F_REPLACE));
    add(nl).or_else(|_| add(nl))
}
const IFA_RT_PRIORITY: u16 = 9;
const IFA_PROTO: u16 = 11;

/// 地址配在哪张网卡上，隧道自己的除外；以及它是不是可以被内核挑作来源的 IPv6 地址。
fn holder(nl: &mut Netlink, ip: IpAddr, tun: u32) -> Option<(u32, bool)> {
    let (mut found, want) = (None, octets(ip));
    // ifaddrmsg：族、前缀长度、标志、范围、网卡。
    let _ = nl.dump(Msg::new(libc::RTM_GETADDR, 0, &[family(ip), 0, 0, 0, 0, 0, 0, 0]), |b| {
        let attrs = b.get(8..).unwrap_or(&[]);
        let a = find(attrs, libc::IFA_LOCAL).or_else(|| find(attrs, libc::IFA_ADDRESS));
        if b.first() == Some(&family(ip)) && a == Some(&want) {
            let live = ip.is_ipv6() && find(attrs, libc::IFA_CACHEINFO).and_then(|c| u32_at(c, 0)).is_some_and(|t| t != 0);
            found = found.or(u32_at(b, 4).filter(|i| *i != tun).map(|i| (i, live)));
        }
    });
    found
}
/// 内核给附加地址的 local 路由写的来源，是同一网段的主地址；补回去的要一样。
fn primary(nl: &mut Netlink, i: &Item) -> IpAddr {
    let mut all: Vec<(Prefix, IpAddr, bool)> = vec![];
    let _ = nl.dump(Msg::new(libc::RTM_GETADDR, 0, &[family(i.ip), 0, 0, 0, 0, 0, 0, 0]), |b| {
        let ip = find(b.get(8..).unwrap_or(&[]), libc::IFA_LOCAL).and_then(|a| Some(IpAddr::from(<[u8; 4]>::try_from(a).ok()?)));
        if let (Some(ip), true) = (ip, u32_at(b, 4) == Some(i.dev)) {
            all.push((Prefix::new(ip, b[1]), ip, b[2] & libc::IFA_F_SECONDARY as u8 != 0));
        }
    });
    let net = all.iter().find(|x| x.1 == i.ip && x.2).map(|x| x.0);
    all.iter().find(|x| Some(x.0) == net && !x.2).map_or(i.ip, |x| x.1)
}
/// 本机发往公网的包从哪个地址出去。mark 让查找不受隧道的影响。
fn outward(v4: bool, mark: u32) -> Option<IpAddr> {
    let (any, far): (IpAddr, IpAddr) = if v4 {
        (Ipv4Addr::UNSPECIFIED.into(), Ipv4Addr::new(192, 0, 2, 1).into())
    } else {
        (Ipv6Addr::UNSPECIFIED.into(), Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).into())
    };
    let s = UdpSocket::bind((any, 0)).ok()?;
    // 安全性：长度就是 mark 的大小。设不上时按没有标记的查。
    unsafe { libc::setsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_MARK, (&raw const mark).cast(), size_of_val(&mark) as u32) };
    s.connect((far, 9)).ok()?; // 只查路由，不发包
    Some(s.local_addr().ok()?.ip())
}
/// 没有配在本机上的地址，网关多半在哪张网卡上问：直连网段包含它的，或者默认路由走的。
fn uplink(ip: IpAddr, tun: &str, mark: u32) -> Option<u32> {
    let all: Vec<_> = addresses().into_iter().filter(|x| x.0 != tun).collect();
    let near = all.iter().filter(|x| Prefix::new(x.1, x.2).contains(ip)).max_by_key(|x| x.2);
    let out = || outward(ip.is_ipv4(), mark).and_then(|a| all.iter().find(|x| x.1 == a));
    super::index(&near.or_else(out)?.0).ok()
}

impl Lend {
    /// 先还原上次崩溃时留下的。
    pub fn new(nl: &mut Netlink, tag: &str) -> Lend {
        let file = file(tag);
        restore(nl, &file);
        Lend { file, items: vec![] }
    }
    fn save(&self) -> io::Result<()> {
        if self.items.is_empty() {
            return fs::remove_file(&self.file).or_else(|e| if e.kind() == io::ErrorKind::NotFound { Ok(()) } else { Err(e) });
        }
        fs::write(&self.file, self.items.iter().map(|i| format!("{} {} {} {}\n", i.ip, i.dev, i.own, i.idle)).collect::<String>())
    }
    /// 借出 want，其余的归还。网卡停用过、地址重新配过之后，内核会补回撤下的路由，因此每次都再撤一遍。
    pub fn apply(&mut self, nl: &mut Netlink, want: &[IpAddr], tun: (&str, u32), mark: u32, err: &mut Errors) {
        if want.is_empty() && self.items.is_empty() {
            return;
        }
        let find = |nl: &mut Netlink, ip: &IpAddr| {
            let own = holder(nl, *ip, tun.1);
            let dev = own.map(|o| o.0).or_else(|| uplink(*ip, tun.0, mark))?;
            Some(Item { ip: *ip, dev, own: own.is_some(), idle: own.is_some_and(|o| o.1) })
        };
        let mut next: Vec<Item> = want.iter().filter_map(|ip| find(nl, ip)).collect();
        // 上次已经改过期限的，这次看到的就是改过的样子。
        for n in &mut next {
            n.idle |= n.own && self.items.iter().any(|i| i.idle && (i.ip, i.dev) == (n.ip, n.dev));
        }
        for i in std::mem::take(&mut self.items) {
            if !next.contains(&i) && !err.note(format!("归还 {}", i.ip), back(nl, &i, next.iter().any(|n| n.ip == i.ip))) {
                self.items.push(i); // 下次再试
            }
        }
        self.items.retain(|i| !next.iter().any(|n| n.ip == i.ip));
        self.items.extend(next);
        err.note(format!("写 {}", self.file), self.save());
        for i in &self.items {
            let r = if i.idle { hide(nl, i) } else { Ok(()) };
            let r = r.and(set_proxy(nl, i, true)).and_then(|()| if i.own { set_local(nl, i, false) } else { Ok(()) });
            err.note(format!("借出 {}", i.ip), r);
        }
    }
}
/// 停止代答；地址还配在那张网卡上时，补回它的路由。moved 表示还要接着借，只是换了网卡，不必补。
fn back(nl: &mut Netlink, i: &Item, moved: bool) -> io::Result<()> {
    let r = set_proxy(nl, i, false);
    if i.own && !moved && holder(nl, i.ip, 0).is_some_and(|h| h.0 == i.dev) {
        return r.and(if i.ip.is_ipv4() { set_local(nl, i, true) } else { renew(nl, i) });
    }
    r
}
/// 按记录文件还原，然后删掉它。
pub fn restore(nl: &mut Netlink, file: &str) {
    for l in fs::read_to_string(file).unwrap_or_default().lines() {
        if let [ip, dev, own, idle] = l.split(' ').collect::<Vec<_>>()[..]
            && let (Ok(ip), Ok(dev)) = (ip.parse(), dev.parse())
        {
            let _ = back(nl, &Item { ip, dev, own: own == "true", idle: idle == "true" }, false);
        }
    }
    let _ = fs::remove_file(file);
}
