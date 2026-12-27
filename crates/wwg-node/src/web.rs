//! 网页控制台和控制器的连接。网页服务在自己的线程里，要控制器做的事经命令行用的同一条通道送进事件循环，
//! 所以存盘、退回和通知成员都与命令行相同；反过来，成员的变化由事件循环告诉它。
use crate::api::{Call, Line};
use crate::client::unix;
use crate::core::Core;
use crate::files::Dir;
use crate::hub::Hub;
use crate::logs::log;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::Arc;
use wwg_api::{Api, Backend, Direction, Event, Options, TestRequest};
use wwg_control::bundle::Collect;
use wwg_control::live::{self, LinkState, Outcome, Sample, Trial};
use wwg_control::{Action, Address, Command, Host, Reply, View};
use wwg_crypto::NodeId;

/// 网页控制台的设置，写在 site.json 里，启动时读取。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Console {
    /// 为空时不提供网页。已经设好的策略仍然有效。
    pub listen: Option<SocketAddr>,
    /// 除了 IP 地址和加入码里的域名以外，还用哪些域名打开。
    pub domains: Vec<String>,
    pub cert: Option<(PathBuf, PathBuf)>,
    /// 前面有自己的反向代理提供 HTTPS。
    pub proxied: bool,
}
impl Default for Console {
    fn default() -> Self {
        Console { listen: Some((Ipv4Addr::LOCALHOST, 9180).into()), domains: vec![], cert: None, proxied: false }
    }
}
impl Console {
    /// 密码不能在网上明文传输，所以只有本机打开、或前面有反向代理时才不用 TLS。
    fn https(&self) -> bool {
        self.cert.is_some() || !self.proxied && self.listen.is_some_and(|a| !a.ip().is_loopback())
    }
}

struct Bridge(Line);
impl Backend for Bridge {
    fn command(&self, c: Command) -> Reply {
        let r = self.0.ask(serde_json::to_value(c).expect("命令总能写成 JSON"));
        r.and_then(|v| serde_json::from_value(v).map_err(|e| format!("应答不合格式：{e}"))).unwrap_or_else(|message| Reply::Error { message })
    }
    fn refresh(&self) {
        let _ = self.0.ask(json!({ "cmd": "refresh" }));
    }
    fn watch(&self, nodes: &[NodeId], secs: u32) {
        let _ = self.0.ask(json!({ "cmd": "watch", "nodes": nodes, "secs": secs }));
    }
    fn test_start(&self, t: &TestRequest) -> Result<(), String> {
        let (up, down) = (t.direction != Direction::Down, t.direction != Direction::Up);
        let trial = Trial { id: t.id.clone(), to: t.to, secs: t.seconds, up, down };
        self.0.ask(json!({ "cmd": "test_start", "from": t.from, "trial": trial })).map(drop)
    }
    fn test_stop(&self, id: &str) {
        let _ = self.0.ask(json!({ "cmd": "test_stop", "id": id }));
    }
    fn collect(&self, id: &NodeId, c: &Collect) -> Result<(), String> {
        self.0.ask(json!({ "cmd": "collect", "to": id, "order": c })).map(drop)
    }
}

pub struct Web {
    api: Arc<Api>,
    /// 已经告诉过控制台的成员，以及当时是否在线、从哪里连来。
    known: HashMap<NodeId, (bool, Option<IpAddr>)>,
    /// 打开控制台的网址；没有提供网页时是原因。
    at: Result<String, String>,
}
impl Web {
    pub fn open(dir: &Dir, line: Line, set: &Console, addrs: &[Address]) -> io::Result<Web> {
        let mut hosts = set.domains.clone();
        hosts.extend(addrs.iter().filter_map(|a| if let Host::Name(n) = &a.host { Some(n.clone()) } else { None }));
        let tls = match &set.cert {
            _ if !set.https() => None,
            Some(c) => Some(wwg_carrier::tls_server(Some(c))?),
            None => {
                let ips = addrs.iter().filter_map(|a| if let Host::Ip(ip) = a.host { Some(ip.to_string()) } else { None });
                let names: Vec<String> = hosts.iter().cloned().chain(ips).collect();
                Some(wwg_carrier::tls_server(Some(&dir.certificate(&names)?))?)
            }
        };
        let kind = if tls.is_some() { "https" } else { "http" };
        let api = Api::open(&dir.0.join("console"), Arc::new(Bridge(line)), Options { hosts, tls, proxied: set.proxied })?;
        let at = match set.listen.map(TcpListener::bind) {
            None => Err("网页控制台没有开启，可以用 wwg-ctl web on 开启".into()),
            // 控制台打不开时，网络照常工作。
            Some(Err(e)) => Err(format!("网页控制台不能监听 {}：{e}", set.listen.expect("有地址才会监听"))),
            Some(Ok(l)) => {
                let port = l.local_addr()?.port();
                let served = api.clone();
                std::thread::Builder::new().name("web".into()).spawn(move || served.serve(l))?;
                let host = match (set.domains.first(), set.listen.map(|a| a.ip())) {
                    (Some(d), _) => d.clone(),
                    (_, Some(ip)) if !ip.is_unspecified() => bracket(&ip),
                    _ => addrs.first().map_or("127.0.0.1".into(), |a| match &a.host {
                        Host::Ip(ip) => bracket(ip),
                        Host::Name(n) => n.clone(),
                    }),
                };
                // 经反向代理时，端口由代理定，这里不知道。
                Ok(if set.proxied && !set.domains.is_empty() { format!("https://{host}/") } else { format!("{kind}://{host}:{port}/") })
            }
        };
        // 只在本机打开的，别人点开通知里的链接也到不了。
        let open = set.listen.is_some_and(|a| !a.ip().is_loopback()) || set.proxied && !set.domains.is_empty();
        api.set_url(at.as_deref().ok().filter(|_| open));
        match &at {
            Ok(url) => log(&format!("网页控制台：{url}")),
            Err(why) if set.listen.is_some() => log(why),
            Err(_) => {}
        }
        Ok(Web { api, known: HashMap::new(), at })
    }

    /// 重新取全部成员的视图交给控制器。
    pub fn views(&self, hub: &mut Hub) {
        let ids: Vec<NodeId> = hub.c.map().members().iter().map(|m| m.id).collect();
        // 控制台还没有管理员时，每台都为空。
        let views: Option<HashMap<NodeId, View>> = ids.into_iter().map(|id| Some((id, self.api.view(&id)?))).collect();
        hub.set_views(views.filter(|_| self.api.setup_code().is_none()));
    }

    /// 控制器处理过事情之后调用：把成员的变化告诉控制台。
    pub fn sync(&mut self, hub: &mut Hub, core: &Core) {
        if hub.reloaded() {
            self.views(hub);
        }
        let members = hub.c.map().members();
        let news = members.iter().filter_map(|m| {
            let old = self.known.get(&m.id);
            let was = old.filter(|o| o.0).and_then(|o| o.1);
            let now = (m.online, if m.online { from(core, &m.id, was) } else { None });
            (old != Some(&now)).then_some((m.id, now))
        });
        let news: Vec<(NodeId, (bool, Option<IpAddr>))> = news.collect();
        if news.iter().any(|n| !self.known.contains_key(&n.0)) {
            // 新成员在控制台处理完之前没有视图，谁也不通；处理完会来要求重取。
            let Reply::Members { members } = hub.c.command(unix(), Command::Members) else { return };
            for m in members.iter().filter(|m| !self.known.contains_key(&m.member.id)) {
                self.api.event(Event::Joined { id: m.member.id, code: m.code });
            }
        }
        for (id, now) in news {
            let old = self.known.insert(id, now);
            if now.0 {
                self.api.event(Event::Online { id, from: now.1 });
            } else if old.is_some_and(|o| o.0) {
                self.api.event(Event::Offline { id });
            }
        }
        for (id, flows, lost) in hub.flows() {
            self.api.event(Event::Flows { id, flows, lost });
        }
        for a in hub.live() {
            match a {
                Action::Links { id, ms, links } => self.api.metrics(&id, ms, links.into_iter().map(|(id, l)| (id, stats(l))).collect()),
                Action::Sample { id, sample } => self.api.test_sample(&id, point(sample)),
                Action::Tested { id, result } => self.api.test_end(&id, result.map(outcome)),
                Action::Piece { id, at, data } => self.api.event(Event::Piece { job: id, at, data }),
                Action::Waiting { id, name } => self.api.event(Event::Waiting { id, name }),
                Action::Proofs { id, proofs } => self.api.event(Event::Proofs { id, proofs }),
                Action::Packed { id, result } => self.api.event(Event::Packed { job: id, result }),
                _ => {}
            }
        }
        for (id, i) in hub.infos() {
            let nics = i.nics.iter().map(|(ip, len, mac)| (format!("{ip}/{len}"), mac.to_string())).collect();
            let info = wwg_api::Info {
                hostname: i.hostname,
                os: i.os,
                kernel: i.kernel,
                version: i.version,
                serial: i.serial,
                nics,
                labels: i.labels,
                jobs: i.jobs,
                running: i.running,
            };
            self.api.event(Event::Info { id, info });
        }
        if self.known.len() > hub.c.map().members().len() {
            let api = &self.api;
            self.known.retain(|id, _| {
                let stays = hub.c.map().get(id).is_some();
                if !stays {
                    api.event(Event::Left { id: *id });
                }
                stays
            });
        }
    }

    /// 控制台和命令行发来的、不归控制器管的请求。
    pub fn call(&self, hub: &mut Hub, call: Call) {
        match call.req["cmd"].as_str() {
            Some("refresh") => {
                self.views(hub);
                call.end(json!({}));
            }
            Some("watch") => {
                let nodes: Vec<NodeId> = serde_json::from_value(call.req["nodes"].clone()).unwrap_or_default();
                hub.c.watch(unix(), &nodes, call.req["secs"].as_u64().unwrap_or(0) as u32);
                call.end(json!({}));
            }
            Some("test_start") => {
                let read = |k: &str| call.req[k].clone();
                let done = match (serde_json::from_value(read("from")), serde_json::from_value(read("trial"))) {
                    (Ok(from), Ok(t)) => hub.c.test(unix(), &from, t),
                    _ => Err("测速的要求不合格式".into()),
                };
                match done {
                    Ok(()) => call.end(json!({})),
                    Err(e) => call.fail(e),
                }
            }
            Some("test_stop") => {
                hub.c.test_stop(call.req["id"].as_str().unwrap_or(""));
                call.end(json!({}));
            }
            Some("collect") => {
                let read = |k: &str| call.req[k].clone();
                let done = match (serde_json::from_value(read("to")), serde_json::from_value(read("order"))) {
                    (Ok(to), Ok(c)) => hub.collect(&to, c),
                    _ => Err("要求不合格式".into()),
                };
                match done {
                    Ok(()) => call.end(json!({})),
                    Err(e) => call.fail(e),
                }
            }
            Some("web") => {
                let (url, why) = (self.at.as_ref().ok(), self.at.as_ref().err());
                call.end(json!({ "url": url, "why": why, "setup_code": self.api.setup_code() }));
            }
            Some("web_password") => {
                // 散列密码要几十毫秒，还要写盘，不能让转发停下来等。
                let (api, mail) = (self.api.clone(), call.req["email"].as_str().unwrap_or("").to_string());
                std::thread::spawn(move || match api.reset_password(&mail) {
                    Ok(p) => call.end(json!({ "password": p })),
                    Err(e) => call.fail(e),
                });
            }
            Some("web_geo") => {
                let (api, get) = (self.api.clone(), call.req["update"].as_bool());
                let change = get.is_some() || call.req["use"] == true;
                // 下载可能要几分钟。
                std::thread::spawn(move || match if change { api.update_geo(get) } else { Ok(()) } {
                    Ok(()) => call.end(json!({ "geo": api.geo_status() })),
                    Err(e) => call.fail(e),
                });
            }
            _ => call.fail("不认识的命令"),
        }
    }
}
fn stats(l: LinkState) -> wwg_api::LinkStats {
    let path = |p: live::PathState| wwg_api::PathStats {
        kind: p.kind.to_string(),
        relay: p.relay,
        mtu: p.mtu as u32,
        active: p.active,
        dead: p.dead,
        rtt_ms: p.rtt_ms,
        min_ms: p.min_ms,
        mbps: p.mbps,
    };
    wwg_api::LinkStats {
        inner_tx: l.inner_tx,
        inner_rx: l.inner_rx,
        wire_tx: l.wire_tx,
        source: l.source,
        repair: l.repair,
        rtx: l.rtx,
        expected: l.expected,
        missed: l.missed,
        fixed: l.fixed,
        refetched: l.refetched,
        gone: l.gone,
        up: l.up,
        fec: l.fec,
        srtt_ms: l.srtt_ms,
        min_ms: l.min_ms,
        mbps: l.mbps,
        mtu: l.mtu as u32,
        count: l.count,
        cipher: l.cipher,
        paths: l.paths.into_iter().map(path).collect(),
    }
}
fn point(s: Sample) -> wwg_api::TestSample {
    let phase = match s.phase {
        live::Phase::Idle => "idle",
        live::Phase::Up => "up",
        live::Phase::Down => "down",
    };
    wwg_api::TestSample { phase: phase.into(), t: s.t, mbps: s.mbps, rtt_ms: s.rtt_ms, loss: s.loss, residual: s.residual }
}
fn outcome(o: Outcome) -> wwg_api::TestResult {
    let delay = |d: live::Delay| wwg_api::Delay { min: d.min, mean: d.mean, p99: d.p99, jitter: d.jitter };
    let way = |w: live::Way| wwg_api::Way {
        rate: w.rate,
        loss: w.loss,
        after_fec: w.after_fec,
        residual: w.residual,
        repair: w.repair,
        rtx: w.rtx,
        dropped: w.dropped,
        delay: w.delay.map(delay),
    };
    wwg_api::TestResult {
        kind: o.kind.map(|k| k.to_string()),
        carriers: Some(o.carriers),
        relayed: Some(o.relayed),
        idle: o.idle.map(delay),
        up: o.up.map(way),
        down: o.down.map(way),
    }
}
fn bracket(ip: &IpAddr) -> String {
    if ip.is_ipv6() { format!("[{ip}]") } else { ip.to_string() }
}
/// 成员现在从哪里连来。经别的中继来的不知道，仍用这次连上时的 `old`。
/// 可能同时从几个地址连来，`old` 还在用时就不换，免得来回变。
fn from(core: &Core, id: &NodeId, old: Option<IpAddr>) -> Option<IpAddr> {
    let chan = core.t.find(id).and_then(|i| core.t.get(i)).and_then(|m| m.chan.as_ref());
    let all: Vec<IpAddr> = chan.iter().flat_map(|c| c.routes.iter().flatten()).map(|r| r.via.to.ip()).filter(|a| !a.is_unspecified()).collect();
    old.filter(|o| all.is_empty() || all.contains(o)).or(all.first().copied())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ctl::Ports;

    #[test]
    fn plain_http_only_where_nobody_listens_in() {
        let on = |at: &str| Console { listen: Some(at.parse().unwrap()), ..Default::default() };
        assert!(!Console::default().https());
        assert!(!on("[::1]:80").https());
        assert!(on("0.0.0.0:80").https() && on("[::]:80").https() && on("192.0.2.1:80").https());
        assert!(!Console { proxied: true, ..on("0.0.0.0:80") }.https());
        assert!(Console { cert: Some(("a".into(), "b".into())), ..Default::default() }.https());
    }
    /// 旧版写的 site.json 里没有这一项。
    #[test]
    fn older_settings_get_a_local_console() {
        let p: Ports = serde_json::from_str(r#"{"udp":7000}"#).unwrap();
        assert_eq!((p.udp, p.web), (7000, Console::default()));
    }
}
