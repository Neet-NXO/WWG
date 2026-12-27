//! 本机的网络配置：地址、路由、出口、DNS、转发和地址伪装。
use crate::{Tun, sys};
use std::io;
use std::net::IpAddr;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use wwg_base::NOT_PUBLIC;
use wwg_base::Prefix;

/// 想要的状态。全部为空（`Default`）等于还原。
#[derive(Clone, Debug, Default, PartialEq)]
pub struct NetConf {
    /// 本机地址。`Prefix::new` 会清掉主机位，所以通常是 /32、/128，网段另写在 routes 里；
    /// 直接构造的 `Prefix { addr, len }` 可以带主机位，此时系统会自动加上直连路由。
    pub addrs: Vec<Prefix>,
    /// 0 表示不改。
    pub mtu: u16,
    /// 经隧道的网段。默认路由请用 exit。包含本机地址的是网络自己的地址段，不与本机原有的网络比较；
    /// 其余的与本机直连的网段按最长前缀匹配，相同时直连的优先。
    ///
    /// 在 Linux 上不放进 main 表，用 `ip route show table all` 查看。main 表里经网关的路由不能优先于隧道：
    /// 它们可能是本地的 DHCP 或路由通告下发的。确实要优先的，用 `ip rule` 加一条更靠前的（优先级小于 16000）。
    pub routes: Vec<Prefix>,
    /// 默认路由走隧道。没有某一族的地址时，这一族一律不可达，因此只写这一项就是断网保护。
    pub exit: Option<Exit>,
    /// 走某个出口的公网网段，不论有没有用全局出口。与 routes 的区别是，本机直连的网段不能优先于它：
    /// 那是本地的 DHCP 说了算的。同样必须设置 mark。
    pub exits: Vec<Prefix>,
    /// 不进隧道的网段，用来从全局出口和 exits 里排除一部分；网段重叠时以更具体的为准。对本网络自己的地址段不起作用。
    pub direct: Vec<Prefix>,
    /// 出口用不了的时候允许走原来的网络：出口不支持的地址族，以及本程序崩溃之后。false 时一律不可达。
    pub fallback: bool,
    /// 为空时不改系统的 DNS，search 也不起作用。用出口时应当设置，否则原来的服务器若在直连网段，查询不经过隧道。
    pub dns: Vec<IpAddr>,
    /// 搜索域。没有出口而搜索域或 split 不为空时，只有这些域名的查询交给 dns（需要 systemd-resolved；
    /// 否则 dns 排在原来的服务器前面）。其余情况下全部查询都交给 dns。
    pub search: Vec<String>,
    /// 只有这些域名及其下级的查询交给 dns，不用作搜索域。
    pub split: Vec<String>,
    /// 全部查询都交给 dns，哪怕 search、split 不为空。
    pub whole: bool,
    /// 本机作为内网路由或出口：转发，并对隧道来源做地址伪装。
    pub forward: Vec<Forward>,
    /// 允许从别处主动连进隧道的来源网段，例如热点的客户端、两地互联时本地的局域网。
    /// 本机的虚拟网桥（容器、虚拟机）不必列出，总是允许。
    pub inward: Vec<Prefix>,
    /// 借给别的成员的地址，由对方配在它的隧道网卡上。发往它们的包一律转发进隧道，网关来问时由本机代答；
    /// 从隧道来的、以它们为来源的包，可以去往公网和 forward 里的网段，不做地址伪装。地址原来就配在本机网卡上也可以，
    /// 归还后复原，但不能是本机自己上网用的那个。
    pub lend: Vec<IpAddr>,
    /// 从别的成员那里借来的地址，配在隧道网卡上。以它们为来源的包，除了去往 routes 和本网络的，也一律进隧道。
    pub borrow: Vec<IpAddr>,
    /// 承载套接字的 fwmark，这些包不进隧道，哪怕目的地址在 routes 里。0 表示没有，此时不能用 exit 和 exits。
    /// 0x20000000 这一位留给地址伪装，不要使用。同一台主机上的几个实例应当用同一个值，否则它们的承载会互相进入对方的隧道。
    pub mark: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Exit {
    /// 出口能不能转发这一族。不能时，除非允许 fallback，否则不可达，避免泄漏。
    pub v4: bool,
    pub v6: bool,
    /// 仍可直连本机所在的网段，只限内网地址段。
    pub lan: bool,
    /// 走出口的连接以借来的哪个地址为来源（IPv4、IPv6），要列在 borrow 里；为空时是本机的隧道地址。
    pub from: [Option<IpAddr>; 2],
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Forward {
    /// 对端可以经本机到达的网段；从隧道来的包，去往没有列出的网段时丢弃，外面的设备也不能主动连进隧道。
    /// 作为出口时写默认路由，它不包括内网地址和本机直连的网段，这些要另外列出。几个网段重叠时以更具体的为准。
    pub to: Prefix,
    pub masquerade: bool,
}

/// 对本机网络的改动。丢弃时全部还原；因 panic 退出时不还原，与崩溃一样保持断网，由下次启动接手。
pub struct Host(sys::Host, Option<NetConf>);

impl Host {
    /// 在 Linux 上顺便清理上次崩溃留下的防火墙规则、内核开关和 DNS 设置；路由规则等第一次 apply 时再换掉。
    /// 在 macOS 上全部等到第一次 apply。
    pub fn new(tun: &Tun) -> io::Result<Host> {
        sys::Host::new(tun.name()).map(|h| Host(h, None))
    }
    /// 可重复调用，只改变化的部分。某一项失败时其余的照做，最后一并报告；再次调用会重试失败的。
    ///
    /// 会阻塞几毫秒到几十毫秒（可能要运行 nft 等命令），只应在配置变化时调用。
    pub fn apply(&mut self, c: &NetConf) -> io::Result<()> {
        self.1 = Some(c.clone());
        self.0.apply(c)
    }
    /// 照上次的配置再来一次：本机直连的网段可能变了，上次可能有没做成的，装好的也可能被别的程序清掉了
    /// （nft flush ruleset、systemd-networkd 重启、DHCP 改写 resolv.conf）。
    ///
    /// 没有变化时不到一毫秒，做转发时每隔几秒要多花几毫秒。应在网络变化时和每隔几十秒时调用。
    pub fn refresh(&mut self) -> io::Result<()> {
        self.1.as_ref().map_or(Ok(()), |c| self.0.apply(c))
    }
}
impl Drop for Host {
    fn drop(&mut self) {
        // 只有这两个系统上留下的东西能由下次启动清理。
        if !(cfg!(any(target_os = "linux", target_os = "macos")) && std::thread::panicking()) {
            let _ = self.0.apply(&NetConf::default());
        }
    }
}

/// 从隧道来的包依次匹配的目的网段，以及放行时要不要伪装；None 表示丢弃。没有匹配上的也丢弃。
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn verdicts(v6: bool, to: &[Forward], near: &[Prefix]) -> Vec<(Prefix, Option<bool>)> {
    let mut list: Vec<_> = to.iter().map(|f| (f.to, Some(f.masquerade))).collect();
    // 网段重叠时以更具体的为准，所以长的排在前面。
    list.sort_by_key(|x| std::cmp::Reverse(x.0.len));
    if let Some(at) = list.iter().position(|x| x.0.is_default()) {
        // 获准当出口，不等于获准访问它所在的内网。IPv6 地址常常是单独分配的，看不出网段，局域网都按 /64 算。
        let near = near.iter().map(|p| if v6 { Prefix::new(p.addr, p.len.min(64)) } else { *p });
        let near = near.filter(|p| !NOT_PUBLIC.iter().any(|n| n.covers(p)) && *p != Prefix::host(p.addr));
        let mut deny: Vec<Prefix> = NOT_PUBLIC.into_iter().chain(near).filter(|p| p.is_ipv4() != v6).collect();
        deny.sort_unstable();
        deny.dedup();
        list.splice(at..at, deny.into_iter().map(|p| (p, None)));
    }
    list
}

/// 收集各步的错误，最后合成一个。
#[derive(Default)]
#[allow(dead_code)] // 没有实现网络配置的平台用不到
pub(crate) struct Errors(Vec<String>, Option<io::ErrorKind>);
#[allow(dead_code)]
impl Errors {
    /// 记下错误，返回是否成功。
    pub fn note<T>(&mut self, what: impl std::fmt::Display, r: io::Result<T>) -> bool {
        if let Err(e) = &r {
            self.1.get_or_insert(e.kind());
            self.0.push(format!("{what}：{e}"));
        }
        r.is_ok()
    }
    pub fn count(&self) -> usize {
        self.0.len()
    }
    pub fn done(self) -> io::Result<()> {
        self.1.map_or(Ok(()), |k| Err(io::Error::new(k, self.0.join("；"))))
    }
}
