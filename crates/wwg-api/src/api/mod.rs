//! 管理接口：认证、分发，以及各接口共用的部分。

mod import;
mod jobs;
mod live;
mod nets;
mod out;
mod peers;
mod places;
mod sso;
#[cfg(test)]
mod tests;
mod users;

use crate::audit::{Log, Who};
use crate::auth::{Guard, digest};
use crate::certs::Certs;
use crate::error::{Fail, Result};
use crate::geo::Geo;
use crate::http::{self, Request, Response};
use crate::link::{Backend, Event, LinkStats};
use crate::model::*;
use crate::oidc::Sso;
use crate::plan::Plan;
use crate::store::Store;
use crate::traffic::{Names, Traffic};
use crate::util::{Time, same, secret};
use jobs::Jobs;
use live::{Live, Tests};
use out::Out;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use sso::regroup;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, TcpListener};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicI64};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use users::{SESSION, user_json};
use wwg_control::proof::Proofs;
use wwg_control::view::View;
use wwg_control::{Command, MemberInfo, Reply};
use wwg_crypto::NodeId;

const COOKIE: &str = "wwg_session";

#[derive(Clone, Debug, Default)]
pub struct Options {
    /// 除了 IP 地址、`localhost` 和设备域名以外，还可以用哪些域名打开控制台。
    /// 必须登记：否则别的网站把自己的域名指到这里，就能让管理员的浏览器替它发请求。
    pub hosts: Vec<String>,
    /// 直接提供 HTTPS；为空时是明文，只应监听本机地址。
    pub tls: Option<Arc<rustls::ServerConfig>>,
    /// 前面有自己的反向代理提供 HTTPS：来客的地址以它加的 X-Forwarded-For 为准。
    pub proxied: bool,
}

pub struct Api {
    store: Store,
    backend: Arc<dyn Backend>,
    opts: Options,
    guard: Guard,
    /// 建立首个管理员时要出示它：同一台机器上的别的用户也连得到控制台。
    setup_code: String,
    plan: Mutex<Option<(Arc<State>, Arc<Plan>)>>,
    queue: Mutex<Sender<Event>>,
    /// 各台设备最近从哪里连来。还没有建立管理员时也记着，建立以后写进状态里。
    from: Mutex<HashMap<NodeId, IpAddr>>,
    geo: Geo,
    /// 离线的时刻，临时设备据此清理。
    away: Mutex<HashMap<NodeId, Time>>,
    /// 已经与控制器对过账。
    synced: AtomicBool,
    live: Live,
    tests: Tests,
    jobs: Jobs,
    certs: Certs,
    /// 正在用第几个随机数。
    window: AtomicI64,
    /// 设备出示了、还没有核对的证书。
    proofs: Mutex<HashMap<NodeId, Proofs>>,
    sso: Sso,
    traffic: Mutex<Traffic>,
    out: Out,
    /// 控制台对外的网址，末尾没有 `/`；只能在本机打开时为空。
    url: Mutex<String>,
}

impl Api {
    /// 打开（或新建）状态目录，并起一个处理设备事件的线程。
    pub fn open(dir: &Path, backend: Arc<dyn Backend>, opts: Options) -> io::Result<Arc<Api>> {
        let (tx, rx) = channel();
        let api = Arc::new(Api {
            store: Store::open(dir)?,
            tests: Tests::open(dir)?,
            jobs: Jobs::open(dir)?,
            certs: Certs::default(),
            window: AtomicI64::new(Certs::window(Time::now())),
            proofs: Mutex::default(),
            backend,
            opts,
            guard: Guard::default(),
            setup_code: secret(10),
            plan: Mutex::new(None),
            queue: Mutex::new(tx),
            from: Mutex::default(),
            geo: Geo::open(dir),
            away: Mutex::default(),
            synced: AtomicBool::new(false),
            live: Live::default(),
            sso: Sso::default(),
            traffic: Mutex::new(Traffic::open(dir)),
            out: Out::open(dir)?,
            url: Mutex::default(),
        });
        let weak = Arc::downgrade(&api);
        std::thread::Builder::new().name("api-events".into()).spawn(move || work(&weak, &rx))?;
        let (weak, ear) = (Arc::downgrade(&api), api.store.ear());
        std::thread::Builder::new().name("api-outbox".into()).spawn(move || ear.map(|ear| out::watch(&weak, &ear)))?;
        Ok(api)
    }
    /// 一直接受连接，不返回。
    pub fn serve(self: &Arc<Self>, l: TcpListener) -> io::Result<()> {
        let api = self.clone();
        let handler = move |mut r: Request| {
            if api.opts.proxied {
                // 最后一项才是代理加的，前面的可能是来客自己写的。
                let all = r.headers.iter().rfind(|h| h.0 == "x-forwarded-for").and_then(|h| h.1.rsplit(',').next());
                r.from = all.and_then(|a| a.trim().parse::<IpAddr>().ok()).map(|a| (a, 0).into());
            }
            api.handle(&r)
        };
        http::serve(l, self.opts.tls.clone(), Arc::new(handler))
    }
    /// 还没有管理员时，返回建立管理员要用的码。
    pub fn setup_code(&self) -> Option<&str> {
        self.store.get().is_none().then_some(self.setup_code.as_str())
    }

    /// 某台设备的视图。只读内存，可以在控制器的主循环里调用。还没有建立管理员时为空，一切照命令行的设置。
    pub fn view(&self, id: &NodeId) -> Option<View> {
        let mut v = self.plan(&self.store.get()?).view(id);
        if let Some(p) = &mut v.prove {
            p.nonce = self.certs.nonce(Certs::window(Time::now()));
        }
        Some(v)
    }
    /// 放进队列就返回。
    pub fn event(&self, e: Event) {
        let _ = lock(&self.queue).send(e);
    }
    /// 设备报来的指标。`ms` 是设备自己的单调时钟。
    pub fn metrics(&self, id: &NodeId, ms: u64, links: Vec<(NodeId, LinkStats)>) {
        self.live.report(*id, ms, links);
    }

    fn plan(&self, st: &Arc<State>) -> Arc<Plan> {
        let mut p = lock(&self.plan);
        match &*p {
            Some((of, plan)) if Arc::ptr_eq(of, st) => plan.clone(),
            _ => {
                let plan = Arc::new(Plan::new(st));
                *p = Some((st.clone(), plan.clone()));
                plan
            }
        }
    }
    /// 改状态；影响到设备视图的，通知控制器。
    fn change<T>(&self, who: &Who, f: impl FnOnce(&mut State, &mut Log) -> Result<T>) -> Result<T> {
        let old = self.store.get();
        let out = self.store.change(who, f)?;
        if let (Some(a), Some(b)) = (old, self.store.get())
            && !Arc::ptr_eq(&a, &b)
        {
            if affects(&a, &b) {
                self.backend.refresh();
            }
            if certified(&b) && !certified(&a) {
                self.nudge(); // 到时候要换随机数
            }
        }
        Ok(out)
    }
    fn command(&self, c: Command) -> Result<Reply> {
        match self.backend.command(c) {
            Reply::Error { message } => Err(Fail::invalid(format!("{message}。"))),
            r => Ok(r),
        }
    }
    fn members(&self) -> Result<Vec<MemberInfo>> {
        match self.command(Command::Members)? {
            Reply::Members { members } => Ok(members),
            r => Err(odd(r)),
        }
    }

    /// 每台设备给人看的名称：在控制台改过的用改过的，否则是成员名。
    fn names(&self, st: &State) -> Result<HashMap<NodeId, String>> {
        let title = |id: &NodeId| st.peers.get(id).map(|p| p.title.clone()).filter(|t| !t.is_empty());
        Ok(self.members()?.into_iter().map(|m| (m.member.id, title(&m.member.id).unwrap_or(m.member.name))).collect())
    }
    /// 一台设备的名称，写日志用；查不到时为空。
    fn title(&self, st: &State, id: &NodeId) -> String {
        self.names(st).ok().and_then(|mut n| n.remove(id)).unwrap_or_default()
    }

    /// 控制台对外的网址，通知里的链接用它。只能在本机打开时为空。
    pub fn set_url(&self, url: Option<&str>) {
        *lock(&self.url) = url.unwrap_or("").trim_end_matches('/').into();
    }

    fn handle(self: &Arc<Self>, req: &Request) -> Response {
        self.route(req).unwrap_or_else(Response::from)
    }
    fn route(self: &Arc<Self>, req: &Request) -> Result<Response> {
        let st = self.store.get();
        self.check_host(req, st.as_deref())?;
        let path: Vec<&str> = req.path.iter().map(String::as_str).collect();
        let Some(("api", path)) = path.split_first().map(|(a, b)| (*a, b)) else { return crate::web::page(req) };
        let method = req.method.as_str();
        // 不需要登录的。
        match (method, path) {
            ("GET", ["instance"]) => {
                return Ok(Response::json(200, &json!({"setup_required": st.is_none(), "setup_code_required": st.is_none()})));
            }
            ("POST", ["setup"]) => return self.setup(req),
            ("POST", ["wwg", "login"]) => return self.login(req),
            ("POST", ["wwg", "logout"]) => return self.logout(req),
            ("GET", ["wwg", "login", "providers"]) => return self.providers(),
            ("GET", ["wwg", "login", "oidc", id]) => return Ok(self.sso(req, Some(id))),
            ("GET", ["wwg", "login", "callback"]) => return Ok(self.sso(req, None)),
            ("GET", ["users", "invites", token]) => return self.invite_info(token),
            ("POST", ["users", "invites", token, "accept"]) => return self.invite_accept(req, token),
            _ => {}
        }
        let st = st.ok_or_else(|| Fail::unauthorized("还没有建立管理员。"))?;
        let c = self.authenticate(req, st)?;
        if let Some(r) = c.users(method, path)? {
            return Ok(r);
        }
        if let Some(r) = c.sso(method, path)? {
            return Ok(r);
        }
        if let Some(r) = c.jobs(method, path)? {
            return Ok(r);
        }
        if let Some(r) = c.peers(method, path)? {
            return Ok(r);
        }
        if let Some(r) = c.nets(method, path)? {
            return Ok(r);
        }
        if let Some(r) = c.live(method, path)? {
            return Ok(r);
        }
        if let Some(r) = c.places(method, path)? {
            return Ok(r);
        }
        if let Some(r) = c.out(method, path)? {
            return Ok(r);
        }
        // 反向代理、AI 网关、要接第三方账号的和云版专有的，都有意不做。
        Err(match path.first() {
            Some(&("integrations" | "reverse-proxies" | "agent-network" | "events")) => Fail::new(501, "WWG 没有这个功能。"),
            _ if path.contains(&"temporary-access") || path.contains(&"edr") => Fail::new(501, "WWG 没有这个功能。"),
            _ => Fail::new(404, "没有这个接口。"),
        })
    }

    /// 只认 IP 地址、localhost、设备域名和登记过的域名。
    fn check_host(&self, req: &Request, st: Option<&State>) -> Result<()> {
        let h = req.host().trim_end_matches('.').to_ascii_lowercase();
        let own = st.map_or(DOMAIN, |s| &s.settings.dns_domain);
        let fine = h.is_empty()
            || h == "localhost"
            || h.parse::<IpAddr>().is_ok()
            || h.strip_suffix(own).is_some_and(|x| x.is_empty() || x.ends_with('.'))
            || self.opts.hosts.iter().any(|x| x.eq_ignore_ascii_case(&h));
        if fine {
            Ok(())
        } else {
            Err(Fail::new(421, format!("控制台没有登记域名 {h}，请改用 IP 地址打开，或用 wwg ctl web on 的 --domain 登记它。")))
        }
    }

    fn authenticate<'a>(self: &'a Arc<Self>, req: &'a Request, st: Arc<State>) -> Result<Ctx<'a>> {
        let now = Time::now();
        let expired = || Fail::unauthorized("登录已失效，请重新登录。");
        let (uid, session) = if let Some(h) = req.header("authorization") {
            let token = h.split_once(' ').filter(|x| x.0.eq_ignore_ascii_case("token") || x.0.eq_ignore_ascii_case("bearer")).map(|x| x.1.trim());
            let hash = digest(token.ok_or_else(expired)?);
            let found = st.tokens.iter().find(|t| same(t.1.hash.as_bytes(), hash.as_bytes()) && t.1.expiration_date > now);
            let (id, t) = found.ok_or_else(|| Fail::unauthorized("访问令牌无效或已过期。"))?;
            if t.last_used.plus_secs(3600) < now {
                // 只为显示，记到小时就够，免得每次请求都写盘。
                let _ = self.store.change(&Who::default(), |s, _| {
                    s.tokens.entry(id.clone()).and_modify(|t| t.last_used = now);
                    Ok(())
                });
            }
            (t.user.clone(), None)
        } else {
            let hash = digest(req.cookie(COOKIE).ok_or_else(expired)?);
            let s = st.sessions.get(&hash).filter(|s| s.expires > now).ok_or_else(expired)?;
            if req.method != "GET" && req.header("x-wwg") != Some("1") {
                return Err(Fail::denied("请求缺少 X-WWG 头，可能不是从控制台发出的。"));
            }
            (s.user.clone(), Some(hash))
        };
        let u = st.users.get(&uid).filter(|u| !u.blocked).ok_or_else(expired)?;
        let who = Who { id: uid.clone(), name: u.name.clone(), email: u.email.clone() };
        let role = u.role;
        if session.is_some() && st.settings.local_mfa_enabled && u.local() && !u.totp_on() {
            // 账号要求两步验证，而这个用户还没有设置：只能去设置它。
            let allowed = matches!(req.path[1..].iter().map(String::as_str).collect::<Vec<_>>()[..], ["users", "current"] | ["wwg", "totp", ..]);
            if !allowed {
                return Err(Fail::denied("账号要求启用两步验证，请先设置。"));
            }
        }
        Ok(Ctx { api: self, req, st, uid, role, who, session })
    }
}

/// 已经登录的一次请求。
struct Ctx<'a> {
    api: &'a Arc<Api>,
    req: &'a Request,
    st: Arc<State>,
    uid: String,
    role: Role,
    who: Who,
    /// 用 cookie 登录时，会话令牌的散列。
    session: Option<String>,
}
impl Ctx<'_> {
    fn need(&self, module: &str, op: Op) -> Result<()> {
        debug_assert!(MODULES.contains(&module), "漏了 {module}：网页看不到有没有权限");
        if self.role.may(module, op) { Ok(()) } else { Err(Fail::denied("你的角色没有这项权限。")) }
    }
    fn body<T: DeserializeOwned>(&self) -> Result<T> {
        body(self.req, self.session.is_some())
    }
    /// 修改时，请求里没有写的字段保持原值。`pairs` 里互斥的字段只要写了一个，另一个就作废。
    fn merge<T: DeserializeOwned>(&self, old: &impl Serialize, pairs: &[[&str; 2]]) -> Result<T> {
        let new: Value = self.body()?;
        let Value::Object(new) = new else { return Err(Fail::bad("请求内容应是一个 JSON 对象。")) };
        let mut v = serde_json::to_value(old).expect("总能写成 JSON");
        let o = v.as_object_mut().expect("只用于对象");
        for [a, b] in pairs {
            match (given(&new, a), given(&new, b)) {
                (true, false) => drop(o.remove(*b)),
                (false, true) => drop(o.remove(*a)),
                _ => {}
            }
        }
        o.extend(new);
        typed(v)
    }
    fn change<T>(&self, f: impl FnOnce(&mut State, &mut Log) -> Result<T>) -> Result<T> {
        self.api.change(&self.who, f)
    }
    /// 改完以后的状态，用来拼应答。
    fn fresh(&self) -> Arc<State> {
        self.api.store.get().unwrap_or_else(|| self.st.clone())
    }
    /// 是不是自己的设备。
    fn owns(&self, id: &NodeId) -> bool {
        self.st.peers.get(id).is_some_and(|p| p.user == self.uid)
    }
}

fn given(o: &serde_json::Map<String, Value>, k: &str) -> bool {
    match o.get(k) {
        None => false,
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(_) => true,
    }
}
/// `browser` 为真时必须标明是 JSON：别的网站不经浏览器询问，发不出这种请求。
fn body<T: DeserializeOwned>(req: &Request, browser: bool) -> Result<T> {
    let json = req.header("content-type").is_some_and(|t| t.split(';').next().unwrap_or("").trim().eq_ignore_ascii_case("application/json"));
    if browser && !json {
        return Err(Fail::new(415, "请求内容应是 JSON，并带上 Content-Type: application/json。"));
    }
    let mut v: Value = serde_json::from_slice(&req.body).map_err(|e| Fail::bad(format!("请求内容不是合法的 JSON：{e}。")))?;
    prune(&mut v);
    typed(v)
}
/// null 与没有写相同。Go 写的客户端常把空列表写成 null。
fn prune(v: &mut Value) {
    match v {
        Value::Object(o) => {
            o.retain(|_, x| !x.is_null());
            o.values_mut().for_each(prune);
        }
        Value::Array(a) => a.iter_mut().for_each(prune),
        _ => {}
    }
}
fn typed<T: DeserializeOwned>(v: Value) -> Result<T> {
    serde_json::from_value(v).map_err(|e| {
        let e = e.to_string();
        Fail::invalid(match e.strip_prefix("missing field `").and_then(|x| x.split('`').next()) {
            Some(f) => format!("缺少 {f}。"),
            None => format!("请求内容有误：{e}。"),
        })
    })
}
fn ok(v: &impl Serialize) -> Result<Option<Response>> {
    Ok(Some(Response::json(200, v)))
}
/// 删除成功时，与 NetBird 一样返回空对象。
fn gone() -> Result<Option<Response>> {
    ok(&json!({}))
}
fn with_id(id: &str, v: &impl Serialize) -> Value {
    let mut v = serde_json::to_value(v).expect("总能写成 JSON");
    v["id"] = id.into();
    v
}
fn odd(r: Reply) -> Fail {
    Fail::internal(format!("控制器的应答不对：{r:?}"))
}
fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn name(s: &str, most: usize) -> Result<String> {
    let s = s.trim();
    if s.is_empty() || s.chars().count() > most || s.chars().any(char::is_control) {
        return Err(Fail::invalid(format!("名称应为 1 到 {most} 个字符。")));
    }
    Ok(s.into())
}
fn groups_exist(st: &State, ids: &[String]) -> Result<()> {
    match ids.iter().find(|g| !st.groups.contains_key(*g)) {
        Some(g) => Err(Fail::invalid(format!("没有编号为 {g} 的组。"))),
        None => Ok(()),
    }
}
fn peer_exists(st: &State, id: &NodeId) -> Result<()> {
    if st.peers.contains_key(id) { Ok(()) } else { Err(Fail::invalid(format!("没有编号为 {id} 的设备。"))) }
}
fn peer_id(s: &str) -> Result<NodeId> {
    s.parse().map_err(|_| Fail::missing("这台设备"))
}
fn metric(m: u32) -> Result<()> {
    if (1..=9999).contains(&m) { Ok(()) } else { Err(Fail::invalid("优先级应在 1 到 9999 之间。")) }
}
fn group_min(st: &State, id: &str) -> Option<Value> {
    let g = st.groups.get(id)?;
    let peers = if g.name == ALL { st.peers.len() } else { g.peers.len() };
    Some(json!({"id": id, "name": g.name, "peers_count": peers, "resources_count": g.resources.len(), "issued": if g.jwt { "jwt" } else { "api" }}))
}

/// 这次改动会不会影响设备的视图。
fn affects(a: &State, b: &State) -> bool {
    let blocked = |s: &State| -> Vec<String> { s.users.iter().filter(|u| u.1.blocked).map(|u| u.0.clone()).collect() };
    let set = |s: &State| (s.settings.dns_domain.clone(), s.settings.ipv6_enabled_groups.clone());
    let logs = |s: &State| {
        let x = &s.settings.extra;
        x.network_traffic_logs_enabled.then(|| (x.network_traffic_logs_groups.clone(), x.network_traffic_packet_counter_enabled))
    };
    let peers = |s: &State| -> Vec<_> {
        s.peers.iter().map(|(i, p)| (*i, p.held, p.expired, p.user.clone(), p.info.clone(), p.certs.keys().cloned().collect::<Vec<_>>())).collect()
    };
    // 只有策略里用到地区时，设备换了地方才要重算。
    let places = |s: &State| -> Vec<Region> {
        let used = s.posture_checks.values().any(|c| c.checks.geo_location_check.is_some());
        s.peers.values().filter(|_| used).map(|p| p.place.clone()).collect()
    };
    a.groups != b.groups
        || a.policies != b.policies
        || a.posture_checks != b.posture_checks
        || a.routes != b.routes
        || a.networks != b.networks
        || a.exit_nodes != b.exit_nodes
        || a.exit_routes != b.exit_routes
        || a.nameservers != b.nameservers
        || a.zones != b.zones
        || a.dns != b.dns
        || logs(a) != logs(b)
        || set(a) != set(b)
        || blocked(a) != blocked(b)
        || peers(a) != peers(b)
        || places(a) != places(b)
}

/// 有没有证书检查。
fn certified(s: &State) -> bool {
    s.posture_checks.values().any(|c| c.checks.certificate_check.is_some())
}

/// 处理设备事件。没有事件、也没有到期的事要做时一直睡着。
fn work(api: &std::sync::Weak<Api>, rx: &Receiver<Event>) {
    let mut wait: Option<Duration> = Some(Duration::ZERO);
    loop {
        let e = match wait {
            Some(w) => rx.recv_timeout(w),
            None => rx.recv().map_err(|_| RecvTimeoutError::Disconnected),
        };
        let Some(api) = api.upgrade() else { return };
        let e = match e {
            Ok(e) => Some(e),
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected) => return,
        };
        // 一次取完，成批加入时只写一次盘。
        let batch: Vec<Event> = e.into_iter().chain(rx.try_iter().take(1000)).collect();
        let done = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| api.absorb(batch)));
        wait = match done {
            Ok(Ok(next)) => next.map(|t| Duration::from_millis((t.0 - Time::now().0).clamp(1000, 86_400_000) as u64)),
            Ok(Err(f)) => {
                eprintln!("设备事件没有处理好，30 秒后再试：{}", f.message);
                Some(Duration::from_secs(30))
            }
            Err(_) => Some(Duration::from_secs(30)),
        };
    }
}
