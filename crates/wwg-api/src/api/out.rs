//! 对接别的系统：发信服务器、通知，以及操作记录和流量记录的外发。
//!
//! 操作记录的文件就是队列，每个去处记着送到了第几条，写在 `outbox.json` 里，重启也不丢。送不到就隔一阵再试，间隔越来越长；
//! 超过三天的不再送。流量记录只在内存里排队，太多时丢掉旧的。每个去处各用一个线程，送完就结束，谁慢也不拖累别人；
//! 没有去处时，一个线程都不用。

use super::*;
use crate::audit::{self, Event as Entry};
use crate::fetch::{self, Line};
use crate::mail;
use crate::outlet::{self, Item, REFUSED, STARS};
use crate::util::new_id;
use serde::Deserialize;
use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::time::Instant;

const FILE: &str = "outbox.json";
/// 有了新的事，等这么久再送，一次改动产生的几条就能放在一起。
const GATHER: Duration = Duration::from_millis(if cfg!(test) { 300 } else { 2000 });
/// 没有送到时，先等这么久，以后每次是上次的四倍，最多约 43 分钟。
const FIRST: Duration = Duration::from_millis(if cfg!(test) { 200 } else { 10_000 });
/// 一次最多取这么多条。
const BATCH: usize = 200;
const OLDEST: i64 = 3 * 86_400;
/// 每个去处最多有这么多条流量记录在排队。
const FLOWS: usize = 5000;
const MOST: usize = 20;

pub(super) struct Out {
    dir: PathBuf,
    /// 各个去处送到了第几条。
    marks: Mutex<BTreeMap<String, u64>>,
    state: Mutex<HashMap<String, Health>>,
    flows: Mutex<HashMap<String, VecDeque<Item>>>,
}
#[derive(Default)]
struct Health {
    busy: bool,
    fails: u32,
    retry: Option<Instant>,
    error: Option<String>,
}
/// 一个去处，和它在 `outbox.json` 里的名称。
enum Outlet {
    Channel(Channel),
    Stream(Stream),
}
fn channel_key(id: &str) -> String {
    format!("channel:{id}")
}
fn stream_key(id: u64) -> String {
    format!("stream:{id}")
}
fn outlets(st: &State) -> impl Iterator<Item = String> {
    let c = st.channels.iter().filter(|c| c.1.enabled).map(|c| channel_key(c.0));
    c.chain(st.streams.iter().filter(|s| s.1.enabled).map(|s| stream_key(*s.0)))
}
fn outlet(st: &State, key: &str) -> Option<Outlet> {
    let (kind, id) = key.split_once(':')?;
    if kind == "channel" {
        st.channels.get(id).filter(|c| c.enabled).cloned().map(Outlet::Channel)
    } else {
        st.streams.get(&id.parse().ok()?).filter(|s| s.enabled).cloned().map(Outlet::Stream)
    }
}

impl Out {
    pub(super) fn open(dir: &Path) -> io::Result<Out> {
        let marks = match std::fs::read(dir.join(FILE)) {
            Ok(b) => serde_json::from_slice(&b).unwrap_or_default(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => BTreeMap::new(),
            Err(e) => return Err(e),
        };
        Ok(Out { dir: dir.into(), marks: Mutex::new(marks), state: Mutex::default(), flows: Mutex::default() })
    }
    /// 记下送到了第几条。
    fn mark(&self, key: &str, id: u64) {
        let mut m = lock(&self.marks);
        m.insert(key.into(), id);
        self.save(&m);
    }
    fn save(&self, m: &BTreeMap<String, u64>) {
        // 写不进去时，重启以后可能重复送几条。
        if let Err(e) = crate::store::write(&self.dir, FILE, &serde_json::to_vec(m).expect("总能写成 JSON")) {
            eprintln!("外发的进度没有保存：{e}");
        }
    }
    /// 设置改了：从头再试。`from` 不为空时，从它之后的开始送。
    fn renew(&self, key: &str, from: Option<u64>) {
        if let Some(h) = lock(&self.state).get_mut(key) {
            (h.fails, h.retry, h.error) = (0, None, None);
        }
        if let Some(from) = from {
            self.mark(key, from);
        }
    }
    fn forget(&self, key: &str) {
        lock(&self.flows).remove(key);
        lock(&self.state).remove(key);
        let mut m = lock(&self.marks);
        if m.remove(key).is_some() {
            self.save(&m);
        }
    }
    fn error(&self, key: &str) -> Option<String> {
        lock(&self.state).get(key)?.error.clone()
    }
}

/// 有新的操作时醒来，看看哪些去处有东西要送。
pub(super) fn watch(api: &std::sync::Weak<Api>, ear: &Receiver<()>) {
    let mut wait = Some(Duration::ZERO);
    loop {
        let r = match wait {
            Some(w) => ear.recv_timeout(w),
            None => ear.recv().map_err(|_| RecvTimeoutError::Disconnected),
        };
        match r {
            Ok(()) => std::thread::sleep(GATHER),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        while ear.try_recv().is_ok() {}
        let Some(api) = api.upgrade() else { return };
        wait = api.dispatch();
    }
}

impl Api {
    /// 给每个有东西要送的去处起一个线程。返回多久以后要再试。
    fn dispatch(self: &Arc<Self>) -> Option<Duration> {
        let st = self.store.get()?;
        let mut next: Option<Duration> = None;
        for key in outlets(&st) {
            let last = self.store.last();
            let mark = *lock(&self.out.marks).entry(key.clone()).or_insert(last);
            if mark >= last && lock(&self.out.flows).get(&key).is_none_or(VecDeque::is_empty) {
                continue;
            }
            let mut all = lock(&self.out.state);
            let h = all.entry(key.clone()).or_default();
            let left = h.retry.map_or(Duration::ZERO, |t| t.saturating_duration_since(Instant::now()));
            if h.busy {
                continue; // 它送完会再响一声
            }
            if !left.is_zero() {
                next = Some(next.map_or(left, |n| n.min(left)));
                continue;
            }
            h.busy = true;
            drop(all);
            let api = self.clone();
            let run = move || {
                let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| api.drain(&key)));
                let r = r.unwrap_or_else(|_| Err("控制台内部出错".into()));
                let mut all = lock(&api.out.state);
                let h = all.entry(key.clone()).or_default();
                h.busy = false;
                match r {
                    Ok(()) => (h.fails, h.retry, h.error) = (0, None, None),
                    Err(e) => {
                        if h.fails == 0 {
                            eprintln!("事件没有送到，稍后再试：{e}");
                        }
                        h.fails += 1;
                        h.retry = Some(Instant::now() + FIRST * (1 << (2 * h.fails.min(5) - 2)));
                        h.error = Some(e);
                    }
                }
                drop(all);
                let _ = api.store.bell.send(());
            };
            if let Err(e) = std::thread::Builder::new().name("api-out".into()).spawn(run) {
                eprintln!("不能外发事件：{e}");
                lock(&self.out.state).clear();
                next = Some(Duration::from_secs(60));
            }
        }
        next
    }
    /// 把一个去处还没有送的都送出去。
    fn drain(&self, key: &str) -> std::result::Result<(), String> {
        let mut line = Line::default();
        loop {
            // 每次都重新取：设置可能刚改过，或者已经删了。
            let Some(st) = self.store.get() else { return Ok(()) };
            let Some(to) = outlet(&st, key) else { return Ok(()) };
            let mark = lock(&self.out.marks).get(key).copied().unwrap_or_else(|| self.store.last());
            let all = self.store.after(mark, BATCH).map_err(|e| format!("读不出操作记录：{e}"))?;
            let Some(end) = all.last().and_then(|e| e.id.parse::<u64>().ok()) else {
                let Outlet::Stream(s) = &to else { return Ok(()) };
                let some: Vec<Item> = lock(&self.out.flows).get(key).into_iter().flatten().take(BATCH).cloned().collect();
                if some.is_empty() {
                    return Ok(());
                }
                let (n, e) = send(&st, &to, &some, &mut line);
                debug_assert!(s.enabled);
                if let Some(q) = lock(&self.out.flows).get_mut(key) {
                    // 送的时候旧的可能被挤掉了，按编号对。
                    let last = n.checked_sub(1).map(|i| &some[i].id);
                    let gone = last.and_then(|l| q.iter().position(|x| x.id == *l)).map_or(0, |i| i + 1);
                    q.drain(..gone);
                }
                e.map_or(Ok(()), Err)?;
                continue;
            };
            let old = Time::now().plus_secs(-OLDEST);
            let mine = |e: &Entry| e.timestamp > old && if let Outlet::Channel(c) = &to { c.event_types.contains(&e.activity_code) } else { true };
            let all: Vec<Entry> = all.into_iter().filter(mine).collect();
            if all.is_empty() {
                self.out.mark(key, end);
                continue;
            }
            let ids: Vec<u64> = all.iter().filter_map(|e| e.id.parse().ok()).collect();
            let items = self.items(&st, all, matches!(&to, Outlet::Channel(c) if c.kind == ChannelKind::Email));
            let (n, e) = send(&st, &to, &items, &mut line);
            match e {
                None => self.out.mark(key, end),
                Some(e) => {
                    if n > 0 {
                        self.out.mark(key, ids[n - 1]);
                    }
                    return Err(e);
                }
            }
        }
    }
    /// `full` 为真时总是写上人的名称。
    fn items(&self, st: &State, all: Vec<Entry>, full: bool) -> Vec<Item> {
        let (url, people) = (lock(&self.url).clone(), full || st.settings.extra.user_email_mapping_enabled);
        // 设备刚加入时，记录里只有编号。
        let members = if all.iter().any(|e| e.meta.get("name").is_none()) { self.members().unwrap_or_default() } else { vec![] };
        let name = |id: &str| {
            let id: NodeId = id.parse().ok()?;
            let title = st.peers.get(&id).map(|p| p.title.clone()).filter(|t| !t.is_empty());
            title.or_else(|| members.iter().find(|m| m.member.id == id).map(|m| m.member.name.clone()))
        };
        all.into_iter()
            .map(|e| {
                let n = name(&e.target_id);
                Item::new(e, n, people, &url)
            })
            .collect()
    }
    /// 新的流量记录，给每个去处排上队。
    pub(super) fn stream_flows(&self, rows: Vec<Value>) {
        let Some(st) = self.store.get() else { return };
        let url = lock(&self.url).clone();
        let mut flows = lock(&self.out.flows);
        for row in rows {
            let item = Item::flow(row, st.settings.extra.user_email_mapping_enabled, &url);
            for key in st.streams.iter().filter(|s| s.1.enabled).map(|s| stream_key(*s.0)) {
                let q = flows.entry(key).or_default();
                if q.len() == FLOWS {
                    q.pop_front();
                }
                q.push_back(item.clone());
            }
        }
        drop(flows);
        let _ = self.store.bell.send(());
    }
    pub(super) fn streaming(&self) -> bool {
        self.store.get().is_some_and(|s| s.streams.values().any(|s| s.enabled))
    }
}

/// 送出一批，返回送到了前几件，以及后面的为什么没有送到。对方明确不收的，算送过了。
fn send(st: &State, to: &Outlet, all: &[Item], line: &mut Line) -> (usize, Option<String>) {
    let mut done = 0;
    while done < all.len() {
        let (n, e) = try_send(st, to, &all[done..], line);
        done += n;
        match e {
            Some(e) if e.starts_with(REFUSED) => {
                eprintln!("事件 {} 没有送出去，不再重试：{e}", all[done].id);
                done += 1;
            }
            Some(e) => return (done, Some(e)),
            None => {}
        }
    }
    (done, None)
}
fn try_send(st: &State, to: &Outlet, all: &[Item], line: &mut Line) -> (usize, Option<String>) {
    let (n, r) = match to {
        Outlet::Stream(s) => return outlet::deliver(s, all, line),
        Outlet::Channel(c) if c.kind == ChannelKind::Webhook => {
            let h: Vec<(String, String)> = c.target.headers.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
            (1, outlet::post(line, &c.target.url, &h, &all[0].json().to_string()))
        }
        Outlet::Channel(_) if st.mail.host.is_empty() => (0, Err("还没有设置发信服务器".into())),
        Outlet::Channel(c) => {
            let (subject, text) = letter(all);
            (all.len(), mail::send(&st.mail, &c.target.emails, &subject, &text))
        }
    };
    match r {
        Ok(()) => (n, None),
        Err(e) => (0, Some(e)),
    }
}
/// 几件事合成一封信。
fn letter(all: &[Item]) -> (String, String) {
    let subject = match all {
        [one] => format!("WWG：{}", one.message),
        _ => format!("WWG：{} 等 {} 件事", all[0].message, all.len()),
    };
    let mut text = String::new();
    for x in all {
        let at = x.at.to_string();
        text += &format!("{} {} UTC  {}\n", &at[..10], &at[11..19], x.message);
        let get = |k: &str| x.meta.get(k).and_then(Value::as_str).unwrap_or("");
        let who = match (get("initiator_name"), get("initiator_email")) {
            ("", "") => continue,
            ("", m) => m.to_string(),
            (n, "") => n.to_string(),
            (n, m) => format!("{n}（{m}）"),
        };
        text += &format!("    操作人：{who}\n");
    }
    if let Some(link) = all.first().map(|x| &x.link).filter(|l| !l.is_empty()) {
        text += &format!("\n在控制台里查看：{link}\n");
    }
    (subject, text)
}

fn invalid(e: String) -> Fail {
    Fail::invalid(format!("{e}。"))
}

impl Ctx<'_> {
    pub(super) fn out(&self, method: &str, path: &[&str]) -> Result<Option<Response>> {
        match path {
            ["wwg", "mail", rest @ ..] => self.mail(method, rest),
            ["integrations", "notifications", "types"] if method == "GET" => {
                self.need("notifications", Op::Read)?;
                ok(&audit::all().map(|(k, v)| (*k, json!(v))).collect::<BTreeMap<_, _>>())
            }
            ["integrations", "notifications", "channels", rest @ ..] => self.channels(method, rest),
            ["event-streaming", rest @ ..] => self.streams(method, rest),
            _ => Ok(None),
        }
    }

    fn mail(&self, method: &str, path: &[&str]) -> Result<Option<Response>> {
        let show = |m: &Mail| json!({"host": m.host, "port": m.port, "security": m.security, "username": m.username, "from": m.from, "password_set": !m.password.is_empty()});
        match (method, path) {
            ("GET", []) => {
                self.need("notifications", Op::Read)?;
                ok(&show(&self.st.mail))
            }
            ("PUT", []) => {
                self.need("notifications", Op::Update)?;
                let mut m: Mail = self.merge(&self.st.mail, &[])?;
                for s in [&mut m.host, &mut m.username, &mut m.from] {
                    *s = s.trim().to_string();
                }
                if m.host.is_empty() {
                    m = Mail::default();
                } else {
                    let old = &self.st.mail;
                    if (m.host != old.host || m.security == Security::None && m.security != old.security)
                        && !m.password.is_empty()
                        && m.password == old.password
                    {
                        // 不然谁能改服务器，谁就能把存着的密码骗出来。
                        return Err(Fail::invalid("发信服务器换了，请重新填写密码。"));
                    }
                    if m.port == 0 || !m.host.bytes().all(|b| b.is_ascii_alphanumeric() || b"-.:".contains(&b)) {
                        return Err(Fail::invalid("发信服务器应写成域名或 IP 地址，端口在 1 到 65535 之间。"));
                    }
                    if !mail::address(&m.from) {
                        return Err(Fail::invalid(format!("“{}”不是邮箱地址。", m.from)));
                    }
                    if m.username.is_empty() {
                        m.password.clear();
                    }
                    if !mail::guarded(&m) {
                        return Err(Fail::invalid("没有加密时不能带用户名和密码，否则路上谁都看得到。请改用 TLS 或 STARTTLS。"));
                    }
                }
                self.change(|s, log| {
                    if s.mail != m {
                        s.mail = m;
                        log.add("wwg.mail.update", &s.id, &[("name", &s.mail.host)]);
                    }
                    Ok(())
                })?;
                let st = self.fresh();
                let mails = st.channels.iter().filter(|c| c.1.kind == ChannelKind::Email);
                mails.for_each(|c| self.api.out.renew(&channel_key(c.0), None));
                let _ = self.api.store.bell.send(());
                ok(&show(&st.mail))
            }
            ("POST", ["test"]) => {
                #[derive(Deserialize)]
                struct To {
                    to: String,
                }
                self.need("notifications", Op::Update)?;
                let To { to } = self.body()?;
                if !mail::address(&to) {
                    return Err(Fail::invalid(format!("“{to}”不是邮箱地址。")));
                }
                if self.st.mail.host.is_empty() {
                    return Err(Fail::precondition("还没有设置发信服务器。"));
                }
                mail::send(&self.st.mail, &[to], "WWG：试发一封邮件", "收到这封邮件，说明发信服务器设置正确。\n").map_err(invalid)?;
                gone()
            }
            _ => Ok(None),
        }
    }

    fn channel_json(&self, id: &str, c: &Channel) -> Value {
        let target = match c.kind {
            ChannelKind::Email => json!({"emails": c.target.emails}),
            ChannelKind::Webhook => {
                let heads: BTreeMap<&String, &str> = c.target.headers.keys().map(|k| (k, STARS)).collect();
                json!({"url": c.target.url, "headers": heads})
            }
        };
        let mut v = json!({"id": id, "type": c.kind, "target": target, "event_types": c.event_types, "enabled": c.enabled});
        if let Some(e) = self.api.out.error(&channel_key(id)) {
            v["last_error"] = format!("{e}。").into();
        }
        v
    }
    fn channels(&self, method: &str, path: &[&str]) -> Result<Option<Response>> {
        let find = |id: &str| self.st.channels.get(id).ok_or_else(|| Fail::missing("这条通知"));
        let name = |c: &Channel| if c.kind == ChannelKind::Email { c.target.emails.join("、") } else { c.target.url.clone() };
        let store = |id: &str, c: Channel, code: &'static str, fresh: bool| {
            let from = fresh.then(|| self.api.store.last());
            self.change(|s, log| {
                if code == "integration.create" && s.channels.len() >= MOST {
                    return Err(Fail::invalid(format!("最多 {MOST} 条通知。")));
                }
                if s.channels.get(id) != Some(&c) {
                    log.add(code, id, &[("name", &name(&c)), ("platform", if c.kind == ChannelKind::Email { "email" } else { "webhook" })]);
                    s.channels.insert(id.into(), c);
                }
                Ok(())
            })?;
            self.api.out.renew(&channel_key(id), from);
            let _ = self.api.store.bell.send(());
            ok(&self.channel_json(id, self.fresh().channels.get(id).ok_or_else(|| Fail::missing("这条通知"))?))
        };
        match (method, path) {
            ("GET", []) => {
                self.need("notifications", Op::Read)?;
                ok(&self.st.channels.iter().map(|(id, c)| self.channel_json(id, c)).collect::<Vec<_>>())
            }
            ("GET", [id]) => {
                self.need("notifications", Op::Read)?;
                ok(&self.channel_json(id, find(id)?))
            }
            ("POST", []) => {
                self.need("notifications", Op::Create)?;
                let mut c: Channel = self.body()?;
                check_channel(&mut c, None)?;
                store(&new_id(), c, "integration.create", true)
            }
            ("PUT", [id]) => {
                self.need("notifications", Op::Update)?;
                let old = find(id)?;
                let mut c: Channel = self.merge(old, &[])?;
                if c.kind != old.kind {
                    return Err(Fail::invalid("通知的方式建好以后不能改，请另外新建一条。"));
                }
                check_channel(&mut c, Some(old))?;
                // 停用期间的事不补发。
                store(id, c, "integration.update", !old.enabled)
            }
            ("DELETE", [id]) => {
                self.need("notifications", Op::Delete)?;
                find(id)?;
                self.change(|s, log| {
                    if let Some(c) = s.channels.remove(*id) {
                        log.add("integration.delete", id, &[("name", &name(&c))]);
                    }
                    Ok(())
                })?;
                self.api.out.forget(&channel_key(id));
                gone()
            }
            _ => Ok(None),
        }
    }

    fn stream_json(&self, id: u64, s: &Stream) -> Value {
        let mut v = json!({
            "id": id, "account_id": self.st.id, "enabled": s.enabled, "platform": s.platform, "created_at": s.created_at, "updated_at": s.updated_at,
            "config": outlet::masked(&s.config),
        });
        if let Some(e) = self.api.out.error(&stream_key(id)) {
            v["last_error"] = format!("{e}。").into();
        }
        v
    }
    fn streams(&self, method: &str, path: &[&str]) -> Result<Option<Response>> {
        let missing = || Fail::missing("这个去处");
        let id = path.first().map(|id| id.parse::<u64>().map_err(|_| Fail::bad("编号应是数字。"))).transpose()?;
        let find = |id: u64| self.st.streams.get(&id).ok_or_else(missing);
        let test = |s: &Stream| {
            let url = lock(&self.api.url).clone();
            let (_, e) = outlet::deliver(s, &[Item::test(&url)], &mut Line::default());
            e.map_or(Ok(()), |e| Err(Fail::invalid(format!("测试事件没有送到：{e}。"))))
        };
        let name = |s: &Stream| s.config.get(outlet::URL).cloned().unwrap_or_default();
        let kind = |s: &Stream| json!(s.platform).as_str().unwrap_or("").to_string();
        match (method, id) {
            ("GET", None) => {
                self.need("event_streaming", Op::Read)?;
                ok(&self.st.streams.iter().map(|(id, s)| self.stream_json(*id, s)).collect::<Vec<_>>())
            }
            ("GET", Some(id)) => {
                self.need("event_streaming", Op::Read)?;
                ok(&self.stream_json(id, find(id)?))
            }
            ("POST", None) => {
                self.need("event_streaming", Op::Create)?;
                let mut s: Stream = self.body()?;
                outlet::unmask(&mut s.config, &BTreeMap::new()).map_err(invalid)?;
                outlet::check(&s.config).map_err(invalid)?;
                test(&s)?;
                (s.created_at, s.updated_at) = (Time::now(), Time::now());
                let from = self.api.store.last();
                let id = self.change(|st, log| {
                    if st.streams.len() >= MOST {
                        return Err(Fail::invalid(format!("最多 {MOST} 个去处。")));
                    }
                    // 编号不重用：别处可能还记着旧的。
                    st.last_stream += 1;
                    log.add("integration.create", st.last_stream, &[("name", &name(&s)), ("platform", &kind(&s))]);
                    st.streams.insert(st.last_stream, s);
                    Ok(st.last_stream)
                })?;
                self.api.out.renew(&stream_key(id), Some(from));
                let _ = self.api.store.bell.send(());
                ok(&self.stream_json(id, self.fresh().streams.get(&id).ok_or_else(missing)?))
            }
            ("PUT", Some(id)) => {
                #[derive(Deserialize)]
                struct Edit {
                    #[serde(default)]
                    config: BTreeMap<String, String>,
                    enabled: Option<bool>,
                }
                self.need("event_streaming", Op::Update)?;
                let old = find(id)?;
                let mut e: Edit = self.body()?;
                outlet::unmask(&mut e.config, &old.config).map_err(invalid)?;
                // 给了网址，就当是整份设置，没有写的是不要了；否则只改给了的几项。
                if !e.config.contains_key(outlet::URL) {
                    let given = std::mem::replace(&mut e.config, old.config.clone());
                    e.config.extend(given);
                }
                e.config.retain(|_, v| !v.is_empty());
                let s = Stream { config: e.config, enabled: e.enabled.unwrap_or(old.enabled), updated_at: Time::now(), ..old.clone() };
                outlet::check(&s.config).map_err(invalid)?;
                if s.enabled {
                    test(&s)?;
                }
                let from = (!old.enabled).then(|| self.api.store.last());
                self.change(|st, log| {
                    log.add("integration.update", id, &[("name", &name(&s)), ("platform", &kind(&s))]);
                    *st.streams.get_mut(&id).ok_or_else(missing)? = s;
                    Ok(())
                })?;
                self.api.out.renew(&stream_key(id), from);
                let _ = self.api.store.bell.send(());
                ok(&self.stream_json(id, self.fresh().streams.get(&id).ok_or_else(missing)?))
            }
            ("DELETE", Some(id)) => {
                self.need("event_streaming", Op::Delete)?;
                find(id)?;
                self.change(|st, log| {
                    if let Some(s) = st.streams.remove(&id) {
                        log.add("integration.delete", id, &[("name", &name(&s)), ("platform", &kind(&s))]);
                    }
                    Ok(())
                })?;
                self.api.out.forget(&stream_key(id));
                gone()
            }
            _ => Ok(None),
        }
    }
}
fn check_channel(c: &mut Channel, old: Option<&Channel>) -> Result<()> {
    if c.event_types.is_empty() {
        return Err(Fail::invalid("请至少选一种要通知的事件。"));
    }
    if let Some(x) = c.event_types.iter().find(|x| !audit::all().any(|n| n.0 == **x)) {
        return Err(Fail::invalid(format!("没有“{x}”这种事件。")));
    }
    c.event_types.sort();
    c.event_types.dedup();
    let t = &mut c.target;
    match c.kind {
        ChannelKind::Email => {
            t.emails.iter_mut().for_each(|e| *e = e.trim().to_string());
            if t.emails.is_empty() || t.emails.len() > 50 {
                return Err(Fail::invalid("请写 1 到 50 个收件人。"));
            }
            if let Some(e) = t.emails.iter().find(|e| !mail::address(e)) {
                return Err(Fail::invalid(format!("“{e}”不是邮箱地址。")));
            }
            *t = Goal { emails: std::mem::take(&mut t.emails), ..Default::default() };
        }
        ChannelKind::Webhook => {
            t.url = t.url.trim().to_string();
            if !fetch::valid(&t.url) {
                return Err(Fail::invalid(format!("网址不对：{}。", t.url)));
            }
            for (k, v) in t.headers.iter_mut().filter(|h| h.1 == STARS) {
                let was = old.filter(|o| fetch::same_place(&o.target.url, &t.url)).and_then(|o| o.target.headers.get(k));
                *v = was
                    .ok_or_else(|| Fail::invalid(format!("{k} 的值是 {STARS}，但{}，请重新填写。", if old.is_some() { "地址换了" } else { "没有存过" })))?
                    .clone();
            }
            outlet::check_heads(t.headers.iter().map(|(k, v)| (k.as_str(), v.as_str()))).map_err(invalid)?;
            t.emails.clear();
        }
    }
    Ok(())
}
