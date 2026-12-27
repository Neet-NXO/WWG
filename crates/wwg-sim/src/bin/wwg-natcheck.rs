//! 检查 NAT 的映射与过滤行为：在内网主机和两台公网主机的命名空间里各开套接字，互相发包，看谁收得到。
//! 用法见 `--help`。
#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("只能在 Linux 上运行");
}

#[cfg(target_os = "linux")]
fn main() {
    if let Err(e) = check::run() {
        eprintln!("{e}");
        std::process::exit(1);
    }
}

#[cfg(target_os = "linux")]
mod check {
    use serde_json::json;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
    use std::time::{Duration, Instant};

    const HELP: &str = "\
用法：wwg-natcheck --inner 命名空间 --outer 命名空间=地址 --outer 命名空间=地址 [选项]

  --inner   内网主机所在的命名空间
  --outer   公网主机所在的命名空间和它的公网地址，要两台，地址不同
  --wait    等多少毫秒没有收到就算收不到；默认 300，须大于往返时延
  --expect  NAT1、NAT2、NAT3、NAT4 或 none；结果不同时退出码为 1

在标准输出打印一行 JSON：
  type       NAT1 全锥形，NAT2 地址受限，NAT3 端口受限，NAT4 对称，none 没有地址转换
  mapping    外部端口取决于什么：endpoint 与目的无关，address 随目的地址变，port 随目的地址和端口变
  filtering  允许谁发进来：endpoint 任何人，address 联系过的地址，port 联系过的地址和端口
  early      内网主机还没有往外发过包时，外面能否发进来
  stable     收到过被拦下的包之后，对那个地址的映射是否不变；打洞时先到的一方总会遇到这种情况
  inner      内网一侧的地址
  mapped     依次发往甲:1、甲:2、乙:1、乙:2 时外面看到的地址";

    #[derive(Clone, Copy, Debug, PartialEq)]
    pub enum By {
        Endpoint,
        Address,
        Port,
    }
    impl By {
        fn name(self) -> &'static str {
            match self {
                By::Endpoint => "endpoint",
                By::Address => "address",
                By::Port => "port",
            }
        }
    }

    /// 依次是发往甲:1、甲:2、乙:1、乙:2 时外面看到的地址。
    pub fn mapping(m: &[SocketAddr; 4]) -> By {
        match () {
            _ if m.iter().all(|x| *x == m[0]) => By::Endpoint,
            _ if m[0] == m[1] && m[2] == m[3] => By::Address,
            _ => By::Port,
        }
    }
    /// 只联系过甲:1 时，甲:2 和乙:1 发来的能否收到。
    pub fn filtering(same_host: bool, other_host: bool) -> By {
        match (same_host, other_host) {
            (_, true) => By::Endpoint,
            (true, false) => By::Address,
            (false, false) => By::Port,
        }
    }
    pub fn class(translated: bool, m: By, f: By) -> &'static str {
        match (translated, m, f) {
            (false, ..) => "none",
            (_, By::Endpoint, By::Endpoint) => "NAT1",
            (_, By::Endpoint, By::Address) => "NAT2",
            (_, By::Endpoint, By::Port) => "NAT3",
            _ => "NAT4",
        }
    }

    struct Probe {
        wait: Duration,
        token: u64,
    }
    impl Probe {
        /// 发 copies 个相同的包，返回对方看到的来源地址；一个也收不到为 None。
        fn send(&mut self, from: &UdpSocket, target: SocketAddr, to: &UdpSocket, copies: usize) -> Option<SocketAddr> {
            self.token += 1;
            let msg = [*b"natcheck", self.token.to_be_bytes()].concat();
            for _ in 0..copies {
                // 发送失败（例如没有路由）与收不到一样处理。
                from.send_to(&msg, target).ok()?;
            }
            let end = Instant::now() + self.wait;
            let mut buf = [0; 64];
            loop {
                let left = end.checked_duration_since(Instant::now()).filter(|d| !d.is_zero())?;
                to.set_read_timeout(Some(left)).ok()?;
                match to.recv_from(&mut buf) {
                    Ok((n, who)) if buf[..n] == msg[..] => return Some(who),
                    _ => {} // 迟到的旧包，或超时；由上面判断是否结束
                }
            }
        }
        /// 必须能到的包，重试几次。
        fn must(&mut self, from: &UdpSocket, target: SocketAddr, to: &UdpSocket) -> Result<SocketAddr, String> {
            (0..5).find_map(|_| self.send(from, target, to, 1)).ok_or(format!("内网主机发往 {target} 的包没有到达"))
        }
        /// 外面发来的能否收到。多发几份：链路上丢掉一个包，不能当成被 NAT 拦下。
        fn admits(&mut self, from: &UdpSocket, target: SocketAddr, to: &UdpSocket) -> bool {
            self.send(from, target, to, 8).is_some()
        }
    }

    pub fn run() -> Result<(), String> {
        let (mut inner, mut outer, mut wait, mut expect) = (String::new(), vec![], 300u64, None);
        let mut args = std::env::args().skip(1);
        while let Some(k) = args.next() {
            if k == "--help" || k == "-h" {
                println!("{HELP}");
                return Ok(());
            }
            let v = args.next().ok_or(format!("{k} 缺少数值"))?;
            match k.as_str() {
                "--inner" => inner = v,
                "--outer" => {
                    let (ns, ip) = v.split_once('=').ok_or("--outer 的格式为 命名空间=地址")?;
                    outer.push((ns.to_string(), ip.parse::<IpAddr>().map_err(|_| format!("不是地址：{ip}"))?));
                }
                "--wait" => wait = v.parse().ok().filter(|v| (1..=60_000).contains(v)).ok_or("--wait 须为 1 到 60000")?,
                "--expect" => expect = Some(v),
                _ => return Err(format!("没有这个参数：{k}")),
            }
        }
        let [a, b] = &outer[..] else { return Err("须给出两台公网主机；用法见 --help".into()) };
        if inner.is_empty() || a.1 == b.1 || a.1.is_ipv4() != b.1.is_ipv4() {
            return Err("须给出内网主机，两台公网主机的地址须不同且同为 IPv4 或 IPv6".into());
        }
        let open = |ns: &str, ip: IpAddr| -> Result<UdpSocket, String> {
            wwg_sim::sys::enter_netns(ns).map_err(|e| format!("无法进入命名空间 {ns}：{e}"))?;
            UdpSocket::bind((ip, 0)).map_err(|e| format!("无法在 {ns} 中绑定 {ip}：{e}"))
        };
        let mut hosts = vec![];
        for (ns, ip) in [a, a, b, b] {
            let s = open(ns, *ip)?;
            hosts.push((s.local_addr().map_err(|e| e.to_string())?, s));
        }
        let any: IpAddr = if a.1.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
        // 先问好内网一侧的地址：另开一个套接字，不影响要测的映射。
        let own = open(&inner, any)?;
        own.connect(hosts[0].0).map_err(|e| format!("内网主机没有到公网的路由：{e}"))?;
        let own = own.local_addr().map_err(|e| e.to_string())?.ip();
        let mut p = Probe { wait: Duration::from_millis(wait), token: 0 };

        let s = open(&inner, any)?;
        let mut mapped = [hosts[0].0; 4];
        for (m, (addr, host)) in mapped.iter_mut().zip(&hosts) {
            *m = p.must(&s, *addr, host)?;
        }
        let inner_addr = SocketAddr::new(own, s.local_addr().map_err(|e| e.to_string())?.port());

        // 过滤要用新的套接字，只联系甲:1。发送之前先看外面能否发进来：外部端口通常与内部端口相同。
        let s = open(&inner, any)?;
        let port = s.local_addr().map_err(|e| e.to_string())?.port();
        let early = p.admits(&hosts[2].1, SocketAddr::new(mapped[0].ip(), port), &s);
        let hole = p.must(&s, hosts[0].0, &hosts[0].1)?;
        if !(0..5).any(|_| p.admits(&hosts[0].1, hole, &s)) {
            return Err(format!("{} 的回复没有到达内网主机", hosts[0].0));
        }
        let same = p.admits(&hosts[1].1, hole, &s);
        let other = p.admits(&hosts[2].1, hole, &s);
        let stable = p.must(&s, hosts[2].0, &hosts[2].1)? == hole;

        let (m, f) = (mapping(&mapped), filtering(same, other));
        let kind = class(mapped[0] != inner_addr, m, f);
        println!(
            "{}",
            json!({"type": kind, "mapping": m.name(), "filtering": f.name(), "early": early, "stable": stable,
                "inner": inner_addr.to_string(), "mapped": mapped.map(|x| x.to_string())})
        );
        match expect {
            Some(e) if e != kind => Err(format!("期望 {e}，实际为 {kind}")),
            _ => Ok(()),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn classes() {
            let m = |p: [u16; 4]| mapping(&p.map(|p| SocketAddr::new([1, 2, 3, 4].into(), p)));
            assert_eq!(
                [m([5; 4]), m([5, 5, 6, 6]), m([5, 6, 5, 6]), m([1, 2, 3, 4]), m([5, 5, 5, 6])],
                [By::Endpoint, By::Address, By::Port, By::Port, By::Port]
            );
            assert_eq!([filtering(true, true), filtering(true, false), filtering(false, false)], [By::Endpoint, By::Address, By::Port]);
            assert_eq!(class(true, By::Endpoint, By::Endpoint), "NAT1");
            assert_eq!(class(true, By::Endpoint, By::Address), "NAT2");
            assert_eq!(class(true, By::Endpoint, By::Port), "NAT3");
            assert_eq!(class(true, By::Address, By::Port), "NAT4");
            assert_eq!(class(true, By::Port, By::Port), "NAT4");
            assert_eq!(class(false, By::Endpoint, By::Port), "none");
        }
        /// 收不到时按时返回；别的包不会被当成回答。
        #[test]
        fn probe_ignores_other_packets() {
            let open = || UdpSocket::bind("127.0.0.1:0").unwrap();
            let (a, b, c) = (open(), open(), open());
            let (at, mut p) = (b.local_addr().unwrap(), Probe { wait: Duration::from_millis(100), token: 0 });
            for i in 0..50 {
                c.send_to(&[i; 50][..i as usize], at).unwrap();
            }
            assert_eq!(p.send(&a, at, &b, 3), a.local_addr().ok());
            assert_eq!(p.send(&a, c.local_addr().unwrap(), &b, 3), None);
        }
    }
}
