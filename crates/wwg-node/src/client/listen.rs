//! 双端直连：监听端自己就是控制器，发起端拿着它给的加入码直接连过来，不需要第三台机器。
//! 控制器和本机的成员在同一个进程里来往，走的仍是平常那套消息，因此两台以上、NAT 之间打洞和中继都照样能用。
use super::*;
use wwg_base::random_below;
use wwg_control::{Auto, Command, Controller, Reply, Settings, Site};
use wwg_crypto::Key;

/// 控制器那一半的状态。
pub(super) const FILE: &str = "listen.json";
/// 本机没有公网地址时，等路由器答复映射的时间（秒）。
const ASK: f64 = 4.0;
/// 自动写进加入码的地址最多这么多个。
const ADDRS: usize = 6;
/// 离开时给各成员的通知，最多等它们确认这么久（秒）。
const BYE: f64 = 1.5;

/// 等着加入码的 wwg listen。
pub(super) struct Opening {
    call: Call,
    until: f64,
}

/// 发起端自己补上的监听端地址，承载和端口仍用加入码里的。排在最前，因为多半是加入码里的地址不对才要补。
pub(super) fn extra(code: &mut JoinCode, hosts: &Value) -> Result<(), String> {
    let mut ports: Vec<(Carrier, u16)> = vec![];
    for a in &code.addrs {
        if !ports.contains(&(a.carrier, a.port)) {
            ports.push((a.carrier, a.port));
        }
    }
    let hosts: Vec<String> = hosts.as_array().into_iter().flatten().filter_map(|x| x.as_str().map(str::to_string)).collect();
    let mut new = addresses_of(&hosts, &ports)?;
    new.extend(code.addrs.drain(..).filter(|a| !new.contains(a)).collect::<Vec<_>>());
    code.addrs = new;
    Ok(())
}
/// 各个域名或地址配上各个端口。
fn addresses_of(hosts: &[String], ports: &[(Carrier, u16)]) -> Result<Vec<Address>, String> {
    let mut out = vec![];
    for h in hosts {
        let bad = || format!("域名或地址不对：{h}。端口请另用 --port 写");
        let host = match h.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>() {
            Ok(ip) => Name::Ip(ip),
            Err(_) if h.contains(':') => return Err(bad()),
            Err(_) => format!("{h}:1").parse::<Address>().map_err(|_| bad())?.host, // 借用它来核对域名
        };
        out.extend(ports.iter().map(|&(carrier, port)| Address { carrier, host: host.clone(), port }));
    }
    Ok(out)
}
/// 不与本机直连的网段重叠的地址池：在 100.64/10 里随机取一个 /16，免得与别的组网程序撞上。
fn pool(near: &[Prefix]) -> Prefix {
    let one = || Prefix::new(Ipv4Addr::new(100, 64 + random_below(64) as u8, 0, 0).into(), 16);
    (0..64).map(|_| one()).find(|p| !near.iter().any(|n| n.overlaps(p))).unwrap_or_else(one)
}

impl Node {
    /// 执行 wwg listen：还不是监听端就先建立网络，然后给出一张加入码。
    pub(super) fn listen(&mut self, t: f64, c: Call) {
        match self.found(&c.req) {
            Ok(()) => {
                let wait = if self.publish() || self.mapper.is_none() { 0.0 } else { ASK };
                self.opening.push(Opening { call: c, until: t + wait });
            }
            Err(e) => c.fail(e),
        }
    }
    /// 按请求里的选项准备好监听端。
    fn found(&mut self, r: &Value) -> Result<(), String> {
        let mut new = self.prefs.clone();
        let port = |k: &str| r[k].as_u64().map(|x| x as u16).filter(|x| *x != 0);
        if let Some(h) = r["hosts"].as_array().filter(|h| !h.is_empty()) {
            new.hosts = h.iter().filter_map(|x| x.as_str().map(str::to_string)).collect();
            addresses_of(&new.hosts, &[(Carrier::Udp, 1)])?;
        }
        if let Some(n) = r["name"].as_str().filter(|n| !n.is_empty()) {
            new.name = n.into();
        }
        new.port = port("port").unwrap_or(new.port);
        new.tcp = port("tcp").unwrap_or(new.tcp);
        new.tls = port("tls").unwrap_or(new.tls);
        let saved = |e: io::Error| format!("保存设置失败：{e}");
        if self.hub.is_some() {
            if (new.port, new.tcp, new.tls) != (self.prefs.port, self.prefs.tcp, self.prefs.tls) {
                return Err(format!("已经在监听 UDP 端口 {}。已加入的设备都靠它连过来，不能更换；要重新开始请先运行 wwg leave", self.port()));
            }
            self.dir.save_prefs(&new).map_err(saved)?;
            self.prefs = new;
            self.report();
            return Ok(());
        }
        if self.net.is_some() {
            return Err("已经加入了一个网络，请先运行 wwg leave".into());
        }
        // 端口写进加入码，此后不变。随机选，免得成为特征；避开系统分配临时端口的范围。
        if new.port == 0 {
            new.port = 10_000 + random_below(20_000) as u16;
        }
        self.bind(&new)?;
        let local = Local { name: if new.name.is_empty() { self.device() } else { new.name.clone() }, ..self.describe() };
        let settings = Settings {
            name: local.name.chars().take(64).collect(),
            pool: match r["pool"].as_str() {
                Some(p) => Some(p.parse().map_err(|_| format!("网段不对：{p}"))?),
                None => Some(pool(&self.core.access.local)),
            },
            // 用不用别人的内网、出口、地址，本来就由用的那一方自己选定，不必再批准一次。
            auto: vec![Auto { tag: None, routes: ["0.0.0.0/0", "::/0"].map(|x| x.parse().expect("写法固定")).into(), exit: true, relay: true, ips: true }],
            ..Default::default()
        };
        let mut c = Controller::new(self.id.clone(), unix(), settings)?;
        c.enroll(unix(), &local.name, &local.platform, local.cipher)?;
        self.dir.save_prefs(&new).map_err(saved)?;
        self.dir.write(FILE, c.save().as_bytes()).map_err(|e| format!("写 {FILE} 失败：{e}"))?;
        self.prefs = new;
        self.hub = Hub::load(self.id.clone(), &self.dir, FILE).map_err(|e| e.to_string())?;
        self.resume(None).map_err(|e| e.to_string())
    }
    /// 改用这些端口。只在还没有加入网络时调用，没有连接会因此中断。
    fn bind(&mut self, p: &Prefs) -> Result<(), String> {
        let busy = |what: &'static str, port: u16| move |e: io::Error| format!("不能监听 {what} 端口 {port}：{e}");
        if p.port != self.port() {
            let old = self.core.main;
            open_main(&mut self.core, p.port).map_err(busy("UDP", p.port))?;
            for s in old.into_iter().flatten() {
                self.core.close_sock(s);
            }
            self.mapper = None; // 映射的是原来的端口
        }
        for (kind, what, port, old) in [(Kind::Tcp, "TCP", p.tcp, self.prefs.tcp), (Kind::Tls, "TLS", p.tls, self.prefs.tls)] {
            if port == 0 || port == old {
                continue;
            }
            if kind == Kind::Tls {
                let names: Vec<String> = p.hosts.clone();
                self.core.net.set_cert(self.dir.certificate(&names).map_err(|e| e.to_string())?);
            }
            self.core.listen(kind, (Ipv4Addr::UNSPECIFIED, port).into()).map_err(busy(what, port))?;
            let _ = self.core.listen(kind, (Ipv6Addr::UNSPECIFIED, port).into());
        }
        Ok(())
    }
    /// 控制器那一半已经读进来，把它和本机的成员接上。client 是上次存盘的，没有就重新领一份。
    pub(super) fn resume(&mut self, client: Option<Client>) -> io::Result<()> {
        let bad = |e: String| io::Error::new(io::ErrorKind::InvalidData, e);
        let local = self.describe();
        let Some(hub) = &mut self.hub else { return Ok(()) };
        hub.c.enroll(unix(), &local.name, &local.platform, local.cipher).map_err(bad)?;
        let (me, net) = (self.id.id(), hub.c.map().net());
        let client = client.filter(|c| c.code().control == me && c.code().net == net);
        // 加入码只是个形式：两边在同一个进程里，用不到里面的密钥和地址。
        let code = JoinCode { control: me, net, key: Key::random(), expires: 0, addrs: vec![] };
        let client = client.unwrap_or_else(|| Client::new(me, code, local));
        self.start(client)?;
        self.publish();
        match &mut self.hub {
            Some(h) => h.start(&mut self.core, &self.dir),
            None => Ok(()),
        }
    }

    /// 本机的成员与控制器来往几趟，直到双方都没有话说，再执行控制器要做的事。
    pub(super) fn pump(&mut self, t: f64) -> io::Result<()> {
        loop {
            let (Some(hub), Some(j)) = (&mut self.hub, &mut self.net) else { return Ok(()) };
            if hub.due(t) {
                let (joined, link) = (j.client.joined(), std::array::from_fn(|_| wwg_base::random_u64() as u8));
                hub.attach(&self.id, link, joined);
                j.control.up = true;
                j.client.connected(&link, !joined, &self.id);
                self.state = "已连接".into();
            }
            let got = hub.inbox();
            for m in &got {
                j.client.input(unix(), m);
            }
            if !hub.linked() && std::mem::take(&mut j.control.up) {
                j.client.disconnected();
            }
            if got.is_empty() && !j.client.busy() {
                break;
            }
            self.client_wake = t;
            self.events(t);
        }
        match &mut self.hub {
            Some(h) => h.settle(t, &mut self.core, &self.dir),
            None => Ok(()),
        }
    }

    /// 更新写进加入码的地址，返回有没有从外网也能用的。没有写明域名或地址时，依次用公网地址、路由器映射来的、
    /// 默认路由用的本机地址，以及其余的本机地址。
    pub(super) fn publish(&mut self) -> bool {
        if self.hub.is_none() {
            return true;
        }
        let ports: Vec<(Carrier, u16)> = [(Carrier::Udp, self.port()), (Carrier::Tcp, self.prefs.tcp), (Carrier::Tls, self.prefs.tls)]
            .into_iter()
            .filter(|x| x.1 != 0 && self.prefs.allows(x.0))
            .collect();
        let usable = |a: &IpAddr| match a {
            _ if self.prefs.lends(*a) => false,
            IpAddr::V4(a) => !a.is_loopback() && !a.is_link_local(),
            IpAddr::V6(a) => !a.is_loopback() && !a.is_unicast_link_local(),
        };
        let route = self.from.unwrap_or_default().into_iter().flatten();
        let mut ips: Vec<IpAddr> = vec![];
        for ip in route.chain(self.local.iter().map(|x| x.1)).filter(usable) {
            if !ips.contains(&ip) {
                ips.push(ip);
            }
        }
        ips.sort_by_key(|ip| !is_public(*ip));
        let open = ips.iter().any(|ip| is_public(*ip) && ip.is_ipv4());
        if !open {
            self.map_port();
        }
        let mapped = self.mapper.as_ref().and_then(|m| m.external()).filter(|a| is_public(a.ip()) && self.prefs.allows(Carrier::Udp));
        let mapped = mapped.map(|a| Address { carrier: Carrier::Udp, host: Name::Ip(a.ip()), port: a.port() });
        let named = addresses_of(&self.prefs.hosts, &ports).unwrap_or_default();
        let sure = !named.is_empty() || open || mapped.is_some();
        let mut addrs = named;
        if self.prefs.hosts.is_empty() {
            let own = |ip: &IpAddr| ports.iter().map(|&(carrier, port)| Address { carrier, host: Name::Ip(*ip), port }).collect::<Vec<_>>();
            let near = ips.iter().position(|ip| !is_public(*ip)).unwrap_or(ips.len());
            addrs.extend(ips[..near].iter().flat_map(own));
            addrs.extend(mapped);
            addrs.extend(ips[near..].iter().flat_map(own));
            addrs.truncate(ADDRS);
        } else if let Some(m) = mapped.filter(|m| !addrs.contains(m)) {
            addrs.push(m);
        }
        let port = self.port();
        let Some(hub) = &mut self.hub else { return sure };
        if !addrs.is_empty() && addrs != hub.c.settings().addrs {
            hub.set_site(Site { reflect: vec![], relay: crate::ctl::relay_ends(&addrs, port) });
            let settings = Settings { addrs, ..hub.c.settings().clone() };
            if let Reply::Error { message } = hub.c.command(unix(), Command::Configure { settings }) {
                self.warn(format!("对外地址没有更新：{message}"));
            }
        }
        sure
    }
    /// 答复等着的 wwg listen，返回最迟何时再看。
    pub(super) fn answer(&mut self, t: f64) -> f64 {
        if self.opening.is_empty() {
            return f64::INFINITY;
        }
        let sure = self.publish();
        let me = self.net.as_ref().and_then(|j| j.client.me()).map(|m| m.addrs().map(|a| a.to_string()).collect::<Vec<_>>());
        let (Some(hub), Some(me)) = (&mut self.hub, me) else { return self.expire(t) };
        let mut next = f64::INFINITY;
        for o in std::mem::take(&mut self.opening) {
            if !sure && t < o.until {
                next = next.min(o.until);
                self.opening.push(o);
                continue;
            }
            let r = &o.call.req;
            let num = |k: &str| r[k].as_u64().map(|x| x as u32);
            let max = num("max");
            let code = Command::NewCode { minutes: num("minutes").unwrap_or(1440), once: max.is_none(), max, approve: true, tags: vec![], note: String::new() };
            // 走管理命令的那条路：先存盘再答复。
            let (tx, rx) = std::sync::mpsc::channel();
            let inner = Call::local(serde_json::to_value(code).expect("命令总能写成 JSON"), tx);
            if let Err(e) = hub.command(&mut self.core, &self.dir, inner) {
                hub.fail(e);
            }
            let v = rx.try_iter().last().unwrap_or_default();
            if let Some(e) = v["error"].as_str().or(v["message"].as_str()) {
                o.call.fail(e);
                continue;
            }
            o.call.end(json!({ "code": v["code"], "addrs": me, "port": self.core.main[0].and_then(|s| self.core.net.local(s)).map(|a| a.port()),
                "tcp": self.prefs.tcp, "tls": self.prefs.tls, "at": hub.c.settings().addrs, "public": sure }));
        }
        next
    }
    /// 迟迟没有准备好的，不再等。
    fn expire(&mut self, t: f64) -> f64 {
        let late = self.opening.extract_if(.., |o| t >= o.until + ASK).collect::<Vec<_>>();
        late.into_iter().for_each(|o| o.call.fail(format!("监听端没有准备好：{}", self.state)));
        self.opening.iter().map(|o| o.until + ASK).fold(f64::INFINITY, f64::min)
    }
    /// 监听端离开，网络也就没有了：先告诉各成员。
    pub(super) fn dissolve(&mut self, t: f64) {
        let me = self.id.id();
        let Some(hub) = &mut self.hub else { return };
        let nodes: Vec<String> = hub.c.map().members().iter().filter(|m| m.id != me).map(|m| m.id.to_string()).collect();
        if nodes.is_empty() {
            return;
        }
        hub.c.command(unix(), Command::Kick { nodes });
        let mut now = t;
        while hub.settle(now, &mut self.core, &self.dir).is_ok() && hub.busy() && now < t + BYE {
            self.core.turn(now + 0.05);
            self.core.notes.clear();
            now = wwg_base::now();
        }
        self.core.net.tx.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_are_built_from_hosts() {
        let ports = [(Carrier::Udp, 7), (Carrier::Tls, 8)];
        let get = |h: &str| addresses_of(&[h.into()], &ports).map(|v| v.iter().map(|a| a.to_string()).collect::<Vec<_>>());
        assert_eq!(get("a.example").unwrap(), ["udp://a.example:7", "tls://a.example:8"]);
        assert_eq!(get("[2001:db8::1]").unwrap(), get("2001:db8::1").unwrap());
        assert_eq!(get("2001:db8::1").unwrap()[0], "udp://[2001:db8::1]:7");
        for bad in ["a.example:7", "1.2.3.4:7", "a b", ""] {
            assert!(get(bad).is_err(), "{bad}");
        }
        let mut code = JoinCode {
            control: NodeId([1; 32]),
            net: wwg_crypto::NetworkId([2; 16]),
            key: Key::random(),
            expires: 0,
            addrs: addresses_of(&["10.0.0.1".into()], &ports).unwrap(),
        };
        extra(&mut code, &json!(["b.example"])).unwrap();
        extra(&mut code, &json!(["b.example"])).unwrap();
        extra(&mut code, &Value::Null).unwrap();
        assert_eq!(
            code.addrs.iter().map(|a| a.to_string()).collect::<Vec<_>>(),
            ["udp://b.example:7", "tls://b.example:8", "udp://10.0.0.1:7", "tls://10.0.0.1:8"]
        );
    }
    #[test]
    fn pool_avoids_the_lan() {
        let half: Prefix = "100.64.0.0/11".parse().unwrap();
        for _ in 0..50 {
            let p = pool(&[half]);
            assert!(!p.overlaps(&half) && p.len == 16 && "100.64.0.0/10".parse::<Prefix>().unwrap().covers(&p));
        }
    }
}
