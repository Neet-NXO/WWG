//! 接口测试：真正的 HTTP 请求，真正的控制器，设备是模拟的。

use super::*;
use crate::sim::Sim;
use crate::sim::geo::{SAMPLE, build};
use crate::store::tests::Temp;
use serde_json::json;
use std::collections::HashSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Instant;
use wwg_control::flow::Flow;
use wwg_control::view::Target;
use wwg_control::{Exit, Grant, Offer, Settings};

const PASS: &str = "Correct horse 7 battery";

struct Net {
    sim: Arc<Sim>,
    api: Arc<Api>,
    at: SocketAddr,
    dir: Temp,
}
/// 一个浏览器或脚本。
struct Web {
    at: SocketAddr,
    cookie: String,
    extra: String,
}
struct Answer {
    code: u16,
    head: String,
    body: Value,
}

impl Net {
    fn bare() -> Net {
        let (sim, dir) = (Sim::new(), Temp::new());
        let (api, at) = Net::start(&sim, &dir);
        Net { sim, api, at, dir }
    }
    fn start(sim: &Arc<Sim>, dir: &Temp) -> (Arc<Api>, SocketAddr) {
        let api = Api::open(&dir.0, sim.clone(), Options::default()).unwrap();
        sim.attach(&api);
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = l.local_addr().unwrap();
        let a = api.clone();
        std::thread::spawn(move || a.serve(l));
        (api, at)
    }
    /// 已经建立所有者并登录。
    fn new() -> (Net, Web) {
        let n = Net::bare();
        let mut w = n.web();
        w.is("POST", "/api/setup", json!({"email": "Root@Example.com", "password": PASS, "name": "站长", "setup_code": n.api.setup_code()}), 200);
        w.login("root@example.com", PASS);
        (n, w)
    }
    fn web(&self) -> Web {
        Web { at: self.at, cookie: String::new(), extra: "X-WWG: 1\r\n".into() }
    }
    /// 新建一个用户并以他的身份登录。
    fn user(&self, admin: &Web, role: &str) -> (Web, String) {
        let mail = format!("{role}@example.com");
        let u = admin.is("POST", "/api/users", json!({"email": mail, "name": role, "role": role, "auto_groups": [], "is_service_user": false}), 200);
        let mut w = self.web();
        w.login(&mail, u["password"].as_str().unwrap());
        (w, u["id"].as_str().unwrap().into())
    }
    fn key(&self, w: &Web, more: Value) -> (String, String) {
        let mut v = json!({"name": "密钥", "type": "reusable", "expires_in": 86400, "auto_groups": [], "usage_limit": 0});
        v.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        let k = w.is("POST", "/api/setup-keys", v, 200);
        (k["id"].as_str().unwrap().into(), k["key"].as_str().unwrap().into())
    }
    fn join(&self, key: &str, name: &str) -> NodeId {
        let id = self.sim.join(key, name, "linux").expect("加入码能用");
        self.settle(|s| s.peers.contains_key(&id));
        id
    }
    /// 设备断线，等控制台也知道了。
    fn offline(&self, id: &NodeId) {
        self.sim.set_online(id, false);
        self.settle(|_| lock(&self.api.away).contains_key(id));
    }
    /// 设备事件在另一个线程里处理，等它做完。
    fn settle(&self, f: impl Fn(&State) -> bool) {
        let end = Instant::now() + Duration::from_secs(5);
        while !f(&self.api.store.get().unwrap()) {
            assert!(Instant::now() < end, "等不到预期的状态");
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    fn view(&self, id: &NodeId) -> View {
        self.api.view(id).unwrap()
    }
}
impl Web {
    fn send(&self, method: &str, path: &str, body: &str) -> BufReader<TcpStream> {
        let mut s = TcpStream::connect(self.at).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let cookie = if self.cookie.is_empty() { String::new() } else { format!("Cookie: {}\r\n", self.cookie) };
        let host = if self.extra.contains("Host:") { "" } else { "Host: localhost\r\n" };
        let kind = if body.is_empty() || self.extra.contains("Content-Type:") { "" } else { "Content-Type: application/json\r\n" };
        let n = body.len();
        write!(s, "{method} {path} HTTP/1.1\r\n{host}{cookie}{}{kind}Content-Length: {n}\r\nConnection: close\r\n\r\n{body}", self.extra).unwrap();
        BufReader::new(s)
    }
    fn raw(&self, method: &str, path: &str, body: &str) -> Answer {
        let mut r = self.send(method, path, body);
        let mut all = String::new();
        r.read_to_string(&mut all).unwrap();
        let (head, body) = all.split_once("\r\n\r\n").expect("有应答头");
        let code = head[9..12].parse().unwrap();
        Answer { code, head: head.into(), body: serde_json::from_str(body).unwrap_or(Value::Null) }
    }
    fn call(&self, method: &str, path: &str, body: Value) -> Answer {
        self.raw(method, path, &if body.is_null() { String::new() } else { body.to_string() })
    }
    fn is(&self, method: &str, path: &str, body: Value, code: u16) -> Value {
        let a = self.call(method, path, body);
        assert_eq!(a.code, code, "{method} {path}：{}", a.body);
        if code >= 400 {
            assert!(a.body["code"] == code && a.body["message"].as_str().is_some_and(|m| !m.is_empty()), "{}", a.body);
        }
        a.body
    }
    fn get(&self, path: &str) -> Value {
        self.is("GET", path, Value::Null, 200)
    }
    fn login(&mut self, mail: &str, pass: &str) -> Value {
        let a = self.call("POST", "/api/wwg/login", json!({"email": mail, "password": pass}));
        assert_eq!(a.code, 200, "{}", a.body);
        self.keep(&a);
        a.body
    }
    fn keep(&mut self, a: &Answer) {
        let line = a.head.lines().find_map(|l| l.strip_prefix("Set-Cookie: ")).expect("有 cookie");
        assert!(line.contains("HttpOnly") && line.contains("SameSite=Strict"));
        self.cookie = line.split(';').next().unwrap().into();
    }
    fn all(&self) -> String {
        let g = self.get("/api/groups");
        g.as_array().unwrap().iter().find(|g| g["name"] == "All").unwrap()["id"].as_str().unwrap().into()
    }
    fn group(&self, name: &str, peers: &[NodeId]) -> String {
        self.is("POST", "/api/groups", json!({"name": name, "peers": peers}), 200)["id"].as_str().unwrap().into()
    }
}
fn id(v: &Value) -> String {
    v["id"].as_str().expect("有编号").into()
}

#[test]
fn first_setup() {
    let n = Net::bare();
    let mut w = n.web();
    assert_eq!(w.get("/api/instance"), json!({"setup_required": true, "setup_code_required": true}));
    w.is("GET", "/api/peers", Value::Null, 401);
    let node = NodeId([1; 32]);
    assert!(n.api.view(&node).is_none() && n.api.setup_code().is_some());

    let mut good = json!({"email": "root@example.com", "password": PASS, "name": "站长"});
    w.is("POST", "/api/setup", good.clone(), 403);
    good["setup_code"] = n.api.setup_code().into();
    // 别的网站发来的表单不带 JSON 类型；域名没有登记的也不收。
    let plain = Web { at: n.at, cookie: String::new(), extra: "Content-Type: text/plain\r\n".into() };
    assert_eq!(plain.raw("POST", "/api/setup", &good.to_string()).code, 415);
    let evil = Web { at: n.at, cookie: String::new(), extra: "Host: evil.example\r\n".into() };
    evil.is("GET", "/api/instance", Value::Null, 421);

    for (k, v) in [("email", "root"), ("password", "short")] {
        let mut bad = good.clone();
        bad[k] = v.into();
        w.is("POST", "/api/setup", bad, 422);
    }
    w.is("POST", "/api/setup", good.clone(), 200);
    w.is("POST", "/api/setup", good, 412);
    assert_eq!(w.get("/api/instance")["setup_required"], false);
    assert!(n.api.setup_code().is_none() && n.api.view(&node).is_some());

    assert_eq!(w.login("ROOT@example.com ", PASS)["role"], "owner");
    let me = w.get("/api/users/current");
    assert!(me["is_current"] == true && me["permissions"]["modules"]["policies"]["delete"] == true && me["permissions"]["is_restricted"] == false);
    // 与没有控制台时一样：全部放行。
    let p = w.get("/api/policies");
    assert_eq!((p[0]["name"].as_str(), p[0]["rules"][0]["sources"][0]["name"].as_str()), (Some("Default"), Some("All")));
}

#[test]
fn sessions() {
    let (n, mut w) = Net::new();
    // 会改动的请求必须带 X-WWG，别的网站加不上它。
    let bare = Web { at: n.at, cookie: w.cookie.clone(), extra: String::new() };
    bare.is("GET", "/api/groups", Value::Null, 200);
    bare.is("POST", "/api/groups", json!({"name": "a"}), 403);
    bare.is("POST", "/api/wwg/logout", Value::Null, 403);

    let mut other = n.web();
    other.is("POST", "/api/wwg/login", json!({"email": "root@example.com", "password": "x"}), 401);
    other.is("POST", "/api/wwg/login", json!({"email": "nobody@example.com", "password": "x"}), 401);
    other.login("root@example.com", PASS);
    let me = id(&w.get("/api/users/current"));
    let new = "Another 9 long one";
    let change = |old: &str, new: &str| json!({"old_password": old, "new_password": new});
    w.is("PUT", &format!("/api/users/{me}/password"), change("x", new), 422);
    w.is("PUT", &format!("/api/users/{me}/password"), change(PASS, "short"), 422);
    w.is("PUT", &format!("/api/users/{me}/password"), change(PASS, new), 200);
    // 别处的登录全部作废，自己的还在。
    other.is("GET", "/api/users/current", Value::Null, 401);
    w.get("/api/users/current");

    let a = w.raw("POST", "/api/wwg/logout", "");
    assert!(a.code == 204 && a.head.contains("Max-Age=0"));
    w.is("GET", "/api/users/current", Value::Null, 401);

    // 忘了密码，在服务器上重设。
    assert!(n.api.reset_password("nobody@example.com").is_err());
    w.login("root@example.com", new);
    let new = &n.api.reset_password("Root@example.com").unwrap();
    w.is("GET", "/api/users/current", Value::Null, 401);
    w.login("root@example.com", new);
    assert_eq!(w.get("/api/events/audit?limit=2")[1]["activity_code"], "wwg.user.password.reset");

    // 猜错几次以后要等。
    let codes: Vec<u16> = (0..8).map(|_| other.call("POST", "/api/wwg/login", json!({"email": "root@example.com", "password": "x"})).code).collect();
    assert!(codes[..4].iter().all(|c| *c == 401) && codes[7] == 429, "{codes:?}");
    let a = other.call("POST", "/api/wwg/login", json!({"email": "root@example.com", "password": new}));
    assert!(a.code == 429 && a.head.contains("Retry-After: "), "{}", a.head);
}

#[test]
fn two_step_login() {
    let (n, w) = Net::new();
    w.is("POST", "/api/wwg/totp", json!({"password": "x"}), 422);
    let t = w.is("POST", "/api/wwg/totp", json!({"password": PASS}), 200);
    assert!(t["uri"].as_str().unwrap().starts_with("otpauth://totp/"));
    // 只取一次时间：测试途中换到下一个 30 秒，“刚用过的”就不是同一个了。
    let start = Time::now().0 as u64 / 30_000;
    let code = |skew: u64| {
        let st = n.api.store.get().unwrap();
        let t = st.users.values().next().unwrap().totp.clone().unwrap();
        format!("{:06}", crate::auth::code_at(&crate::util::unhex(&t.secret).unwrap(), start + skew))
    };
    w.is("POST", "/api/wwg/totp/confirm", json!({"code": "000000x"}), 422);
    let saved = w.is("POST", "/api/wwg/totp/confirm", json!({"code": code(0)}), 200);
    assert_eq!(w.get("/api/wwg/totp"), json!({"enabled": true, "required": false}));

    let mut b = n.web();
    let login = |code: &str| json!({"email": "root@example.com", "password": PASS, "code": code});
    assert_eq!(b.is("POST", "/api/wwg/login", login(""), 401)["totp_required"], true);
    // 刚用过的验证码不能再用。
    let used = b.is("POST", "/api/wwg/login", login(&code(0)), 401);
    assert_eq!(used["totp_required"], true);
    let a = b.call("POST", "/api/wwg/login", login(&code(1)));
    assert_eq!(a.code, 200, "{}", a.body);
    b.keep(&a);
    // 恢复码只能用一次。
    let spare = saved["recovery_codes"][0].as_str().unwrap();
    b.is("POST", "/api/wwg/login", login(spare), 200);
    b.is("POST", "/api/wwg/login", login(spare), 401);
    b.is("POST", "/api/wwg/totp/disable", json!({"password": PASS, "code": "1"}), 422);
    b.is("POST", "/api/wwg/totp/disable", json!({"password": PASS, "code": saved["recovery_codes"][1]}), 204);

    // 账号要求两步验证以后，没有设置的人只能去设置它。
    let acc = id(&w.get("/api/accounts")[0]);
    w.is("PUT", &format!("/api/accounts/{acc}"), json!({"settings": {"local_mfa_enabled": true}}), 200);
    w.get("/api/users/current");
    w.is("GET", "/api/groups", Value::Null, 403);
    assert_eq!(w.get("/api/wwg/totp")["required"], true);
}

/// 每个角色能读和能改的，与 NetBird 的说明一致。
#[test]
fn roles() {
    let (n, w) = Net::new();
    let all = w.all();
    let mine = id(&w.get("/api/users/current"));
    let policy = json!({"name": "p", "enabled": true, "rules": [{"name": "r", "enabled": true, "action": "accept", "bidirectional": true, "protocol": "all",
        "sources": [all], "destinations": [all]}]});
    let key = json!({"name": "k", "type": "one-off", "expires_in": 86400, "auto_groups": [], "usage_limit": 0});
    let reads =
        ["policies", "groups", "networks", "routes", "exit-nodes", "dns/zones", "dns/nameservers", "dns/settings", "posture-checks", "setup-keys", "users"];
    let more = ["events/audit", "accounts", "wwg/settings", "wwg/exit-routes", "wwg/speedtests"];
    // 角色，能否读，能否改策略，能否建安装密钥，能否建用户，能否建访问令牌
    let table = [
        ("admin", 200, 200, 200, 200, 200),
        ("network_admin", 200, 200, 403, 403, 200),
        ("auditor", 200, 403, 403, 403, 403),
        ("user", 403, 403, 403, 403, 403),
        ("billing_admin", 403, 403, 403, 403, 403),
    ];
    for (role, read, edit, keys, users, tokens) in table {
        let (u, uid) = n.user(&w, role);
        for path in reads.iter().chain(&more) {
            // 普通用户看得到自己，也看得到自己设备的测速
            let want = if ["users", "wwg/speedtests"].contains(path) { 200 } else { read };
            u.is("GET", &format!("/api/{path}"), Value::Null, want);
        }
        if read == 403 {
            assert_eq!(u.get("/api/users").as_array().unwrap().len(), 1);
        }
        assert_eq!(u.get("/api/peers"), json!([]));
        u.is("POST", "/api/policies", policy.clone(), edit);
        u.is("POST", "/api/setup-keys", key.clone(), keys);
        u.is("POST", "/api/users", json!({"email": format!("by-{role}@example.com"), "role": "user", "auto_groups": [], "is_service_user": false}), users);
        u.is("POST", &format!("/api/users/{uid}/tokens"), json!({"name": "t", "expires_in": 30}), tokens);
        u.is("POST", &format!("/api/users/{mine}/tokens"), json!({"name": "t", "expires_in": 30}), 403);
        u.is("PUT", &format!("/api/users/{mine}"), json!({"role": "user", "auto_groups": [], "is_blocked": false}), 403);
        u.is("DELETE", &format!("/api/users/{mine}"), Value::Null, 403);
        // 谁都不能给自己升级。
        assert!(u.call("PUT", &format!("/api/users/{uid}"), json!({"role": "owner", "auto_groups": [], "is_blocked": false})).code >= 400);
        let me = u.get("/api/users/current");
        assert_eq!(
            (&me["role"], &me["permissions"]["features"]),
            (
                &json!(role),
                &json!(["identity_providers", "geo_check", "certificate_check", "notifications", "event_streaming", "network_traffic", "remote_jobs"])
            )
        );
    }
}

#[test]
fn users() {
    let (n, w) = Net::new();
    let (u, uid) = n.user(&w, "user");
    let at = format!("/api/users/{uid}");
    w.is("POST", "/api/users", json!({"email": "USER@example.com", "role": "user", "auto_groups": [], "is_service_user": false}), 409);
    w.is("POST", "/api/users", json!({"email": "b@example.com", "role": "owner", "auto_groups": [], "is_service_user": false}), 422);
    w.is("POST", "/api/users", json!({"email": "b@example.com", "role": "user", "auto_groups": ["nope"], "is_service_user": false}), 422);
    // 停用立即生效，正开着的登录也作废。
    let v = w.is("PUT", &at, json!({"role": "user", "auto_groups": [], "is_blocked": true}), 200);
    assert_eq!((v["status"].as_str(), v["is_blocked"].as_bool()), (Some("blocked"), Some(true)));
    u.is("GET", "/api/users/current", Value::Null, 401);
    // 没写的字段保持原值。
    let v = w.is("PUT", &at, json!({"is_blocked": false}), 200);
    assert_eq!((v["status"].as_str(), v["role"].as_str()), (Some("active"), Some("user")));

    // 转让以后只有一个所有者。
    let me = id(&w.get("/api/users/current"));
    w.is("PUT", &format!("/api/users/{me}"), json!({"role": "admin"}), 422);
    w.is("PUT", &at, json!({"role": "owner"}), 200);
    let roles: Vec<Value> = w.get("/api/users").as_array().unwrap().iter().map(|u| u["role"].clone()).collect();
    assert_eq!(roles.iter().filter(|r| *r == "owner").count(), 1);
    assert_eq!(w.get("/api/users/current")["role"], "admin");
    w.is("PUT", &at, json!({"role": "user"}), 403);
    w.is("DELETE", &at, Value::Null, 403);

    // 服务账号没有密码，用访问令牌。
    let s = w.is("POST", "/api/users", json!({"name": "机器人", "role": "auditor", "auto_groups": [], "is_service_user": true}), 200);
    assert!(s.get("password").is_none());
    assert_eq!(w.get("/api/users?service_user=true").as_array().unwrap().len(), 1);
    let path = format!("/api/users/{}/tokens", id(&s));
    w.is("POST", &path, json!({"name": "t", "expires_in": 366}), 422);
    let t = w.is("POST", &path, json!({"name": "t", "expires_in": 30}), 200);
    let plain = t["plain_token"].as_str().unwrap();
    for scheme in ["Token", "Bearer"] {
        let bot = Web { at: n.at, cookie: String::new(), extra: format!("Authorization: {scheme} {plain}\r\n") };
        bot.get("/api/groups");
        bot.is("POST", "/api/groups", json!({"name": "x"}), 403);
    }
    let list = w.get(&path);
    assert!(list[0].get("last_used").is_some() && !list.to_string().contains(plain));
    let disk = std::fs::read_to_string(n.dir.0.join("console.json")).unwrap() + &std::fs::read_to_string(n.dir.0.join("audit.jsonl")).unwrap();
    assert!(!disk.contains(plain) && !disk.contains(PASS) && !disk.contains(w.cookie.split('=').nth(1).unwrap()));
    w.is("DELETE", &format!("{path}/{}", id(&t["personal_access_token"])), Value::Null, 200);
    let bot = Web { at: n.at, cookie: String::new(), extra: format!("Authorization: Token {plain}\r\n") };
    bot.is("GET", "/api/groups", Value::Null, 401);
    w.is("DELETE", &format!("/api/users/{}", id(&s)), Value::Null, 200);
}

#[test]
fn invites() {
    let (n, w) = Net::new();
    let g = w.group("开发", &[]);
    let ask = json!({"email": "new@example.com", "name": "新人", "role": "user", "auto_groups": [g], "expires_in": 7200});
    let i = w.is("POST", "/api/users/invites", ask.clone(), 200);
    w.is("POST", "/api/users/invites", ask, 409);
    let old = i["invite_token"].as_str().unwrap().to_string();
    assert!(w.get("/api/users/invites")[0].get("invite_token").is_none());
    let new = w.is("POST", &format!("/api/users/invites/{}/regenerate", id(&i)), Value::Null, 200)["invite_token"].as_str().unwrap().to_string();

    let mut b = n.web();
    b.is("GET", &format!("/api/users/invites/{old}"), Value::Null, 404);
    let info = b.get(&format!("/api/users/invites/{new}"));
    assert_eq!((info["email"].as_str(), info["valid"].as_bool(), info["invited_by"].as_str()), (Some("new@example.com"), Some(true), Some("站长")));
    b.is("POST", &format!("/api/users/invites/{new}/accept"), json!({"password": "weak"}), 422);
    b.is("POST", &format!("/api/users/invites/{new}/accept"), json!({"password": PASS}), 200);
    b.is("POST", &format!("/api/users/invites/{new}/accept"), json!({"password": PASS}), 404);
    assert_eq!(b.login("new@example.com", PASS)["auto_groups"], json!([g]));
    // 组还被用户用着，不能删。
    w.is("DELETE", &format!("/api/groups/{g}"), Value::Null, 400);
}

/// 启用控制台之前在命令行里批准过的内网、出口和 DNS，建立管理员之后照样能用。
#[test]
fn earlier_grants_are_kept() {
    let n = Net::bare();
    let new = Command::NewCode { minutes: 0, once: false, max: None, approve: true, tags: vec![], note: String::new() };
    let Reply::Code { code } = n.sim.direct(new) else { panic!() };
    let [a, b, c] = ["a", "b", "c"].map(|x| n.sim.join(&code.code, x, "linux").unwrap());
    let nets = |list: &[&str]| list.iter().map(|x| x.parse().unwrap()).collect::<Vec<wwg_base::Prefix>>();
    let both = nets(&["10.1.0.0/16", "10.9.9.9/32"]);
    n.sim.offer(&a, Offer { routes: [&both[..], &nets(&["10.2.0.0/16"])].concat(), exit: Exit { v4: true, v6: false }, ..Default::default() });
    n.sim.offer(&b, Offer { routes: both.clone(), ..Default::default() });
    let ok = |c: Command| assert!(matches!(n.sim.direct(c), Reply::Done { .. }));
    ok(Command::GrantRoutes { node: "a".into() });
    ok(Command::GrantRoutes { node: "b".into() });
    ok(Command::Grant { node: "a".into(), grant: Grant { exit: true, ..Default::default() } });
    let Reply::Settings { settings } = n.sim.direct(Command::Settings) else { panic!() };
    let dns = "10.1.0.53".parse().unwrap();
    ok(Command::Configure { settings: Settings { dns: vec![dns], search: vec!["corp.example".into()], ..settings } });

    let mut w = n.web();
    let owner = json!({"email": "root@example.com", "password": PASS, "setup_code": n.api.setup_code()});
    w.is("POST", "/api/setup", owner, 200);
    w.login("root@example.com", PASS);
    let v = n.view(&c);
    let mut reach: Vec<(Target, Vec<NodeId>)> = v.reach.iter().map(|r| (r.to.clone(), r.via.iter().map(|x| x.0).collect())).collect();
    reach.iter_mut().for_each(|r| r.1.sort());
    reach.sort();
    let mut two = vec![a, b];
    two.sort();
    assert_eq!(reach, [(Target::Net(both[0]), two.clone()), (Target::Net(nets(&["10.2.0.0/16"])[0]), vec![a]), (Target::Net(both[1]), two)]);
    assert!(v.peers.has(&a) && v.peers.has(&b) && v.exits.len() == 1 && v.exits[0].name == "a" && !v.exits[0].auto && v.exits[0].global);
    assert_eq!(
        v.dns.servers.iter().map(|s| (s.at.clone(), s.domains.clone())).collect::<HashSet<_>>(),
        HashSet::from([(vec![(dns, 53)], vec![]), (vec![(dns, 53)], vec!["corp.example".into()])])
    );
    let serves = |id: &NodeId| n.view(id).forward.iter().map(|f| (f.to.clone(), f.masquerade)).collect::<Vec<_>>();
    assert_eq!((serves(&a).len(), serves(&b).len(), serves(&c).len()), (4, 2, 0));
    // 都是普通的设置，可以照常改和删。
    for (list, count) in [("networks", 2), ("exit-nodes", 1), ("policies", 3), ("dns/nameservers", 2)] {
        let all = w.get(&format!("/api/{list}"));
        assert_eq!(all.as_array().unwrap().len(), count, "{list}");
    }
}

#[test]
fn setup_keys_and_groups() {
    let (n, w) = Net::new();
    let (all, dev) = (w.all(), w.group("开发", &[]));
    let bad = |more: Value| {
        let mut v = json!({"name": "k", "type": "reusable", "expires_in": 86400, "auto_groups": [], "usage_limit": 0});
        v.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        v
    };
    w.is("POST", "/api/setup-keys", bad(json!({"type": "x"})), 422);
    w.is("POST", "/api/setup-keys", bad(json!({"expires_in": 60})), 422);
    w.is("POST", "/api/setup-keys", bad(json!({"auto_groups": ["x"]})), 422);

    let (kid, key) = n.key(&w, json!({"auto_groups": [dev], "usage_limit": 2}));
    let shown = w.get(&format!("/api/setup-keys/{kid}"));
    let mask = shown["key"].as_str().unwrap();
    assert!(mask.starts_with("****") && key.ends_with(&mask[4..]) && mask.len() < 12);
    let a = n.join(&key, "nas");
    let b = n.join(&key, "Build Box");
    // 用满以后控制器不再认它。
    assert_eq!(w.get(&format!("/api/setup-keys/{kid}"))["state"], "overused");
    assert!(n.sim.join(&key, "third", "linux").is_none());
    let g = w.get(&format!("/api/groups/{dev}"));
    assert_eq!((g["peers_count"].as_u64(), g["peers"].as_array().unwrap().len()), (Some(2), 2));
    assert_eq!(w.get(&format!("/api/groups/{all}"))["peers_count"], 2);
    assert_eq!(w.get("/api/groups?name=%E5%BC%80%E5%8F%91").as_array().unwrap().len(), 1);
    w.is("GET", "/api/groups?name=none", Value::Null, 404);

    let p = w.get(&format!("/api/peers/{a}"));
    assert_eq!((p["name"].as_str(), p["dns_label"].as_str(), p["connected"].as_bool()), (Some("nas"), Some("nas.wwg.internal"), Some(true)));
    assert!(p["ip"].as_str().unwrap().starts_with("10.") || p["ip"].as_str().unwrap().contains('.'));
    assert!(p["connection_ip"].as_str().unwrap().starts_with("198.51.100."));

    // 组名不能重复，All 不能动；改组要写明成员。
    w.is("POST", "/api/groups", json!({"name": "开发"}), 409);
    w.is("PUT", &format!("/api/groups/{all}"), json!({"name": "x", "peers": []}), 422);
    w.is("DELETE", &format!("/api/groups/{all}"), Value::Null, 422);
    w.is("PUT", &format!("/api/groups/{dev}"), json!({"name": "开发", "peers": ["x"]}), 422);
    let g = w.is("PUT", &format!("/api/groups/{dev}"), json!({"name": "研发", "peers": [b]}), 200);
    assert_eq!((g["name"].as_str(), g["peers"][0]["id"].as_str()), (Some("研发"), Some(b.to_string().as_str())));
    let g = w.is("PUT", &format!("/api/groups/{dev}"), json!({"name": "开发"}), 200);
    assert_eq!(g["peers_count"], 1);

    // 吊销后不能再用来加入，已经加入的不受影响。
    let (kid, key) = n.key(&w, json!({"type": "one-off"}));
    let k = w.is("PUT", &format!("/api/setup-keys/{kid}"), json!({"revoked": true, "auto_groups": []}), 200);
    assert_eq!((k["state"].as_str(), k["valid"].as_bool()), (Some("revoked"), Some(false)));
    assert!(n.sim.join(&key, "late", "linux").is_none());
    w.is("DELETE", &format!("/api/setup-keys/{kid}"), Value::Null, 200);
    w.is("GET", &format!("/api/setup-keys/{kid}"), Value::Null, 404);
    // 附加的域名标签：密钥准许才算数。
    let named = |more: Value, name: &str| {
        let (kid, key) = n.key(&w, more);
        let x = n.join(&key, name);
        n.api.event(Event::Info { id: x, info: Info { labels: vec!["db".into()], ..Default::default() } });
        n.settle(|s| !s.peers[&x].info.labels.is_empty());
        (w.get(&format!("/api/setup-keys/{kid}"))["allow_extra_dns_labels"].clone(), w.get(&format!("/api/peers/{x}"))["extra_dns_labels"].clone())
    };
    assert_eq!(named(json!({"allow_extra_dns_labels": true}), "db-1"), (json!(true), json!(["db"])));
    assert_eq!(named(json!({}), "db-2"), (json!(false), json!([])));
    assert_eq!(n.view(&a).labels.len(), 1);
    // 一次性的只能用一次。
    let (_, key) = n.key(&w, json!({"type": "one-off"}));
    n.join(&key, "once");
    assert!(n.sim.join(&key, "twice", "linux").is_none());
}

#[test]
fn peers() {
    let (n, w) = Net::new();
    let (_, key) = n.key(&w, json!({}));
    let (a, b) = (n.join(&key, "a"), n.join(&key, "b"));
    let at = format!("/api/peers/{a}");
    let v =
        w.is("PUT", &at, json!({"name": "Office NAS", "ssh_enabled": false, "login_expiration_enabled": false, "inactivity_expiration_enabled": false}), 200);
    assert_eq!(
        (v["name"].as_str(), v["dns_label"].as_str(), v["login_expiration_enabled"].as_bool()),
        (Some("Office NAS"), Some("office-nas.wwg.internal"), Some(false))
    );
    // 中文名称只用来显示，设备域名不变。
    let v = w.is("PUT", &at, json!({"name": "办公室"}), 200);
    assert_eq!((v["name"].as_str(), v["dns_label"].as_str()), (Some("办公室"), Some("office-nas.wwg.internal")));
    // 重名时自动加编号。
    let v = w.is("PUT", &format!("/api/peers/{b}"), json!({"name": "office nas"}), 200);
    assert_eq!(v["dns_label"], "office-nas-2.wwg.internal");
    w.is("PUT", &at, json!({"ssh_enabled": true}), 501);
    w.is("PUT", &at, json!({"ip": "8.8.8.8"}), 422);
    let ip = w.get("/api/accounts")[0]["settings"]["network_range"].as_str().unwrap().split('.').take(2).collect::<Vec<_>>().join(".") + ".7.7";
    assert_eq!(w.is("PUT", &at, json!({"ip": ip}), 200)["ip"], ip.as_str());

    let list = w.get("/api/peers");
    assert!(list.as_array().unwrap().iter().all(|p| p["accessible_peers_count"] == 1));
    assert_eq!(w.get("/api/peers?name=%E5%8A%9E%E5%85%AC%E5%AE%A4").as_array().unwrap().len(), 1);
    let near = w.get(&format!("{at}/accessible-peers"));
    assert!(near[0]["id"] == b.to_string() && near[0].get("groups").is_none());

    // 收回批准：留在列表里，但谁也看不到它。
    let v = w.is("PUT", &at, json!({"approval_required": true}), 200);
    assert_eq!(v["approval_required"], true);
    assert!(n.view(&a).peers.none() && !n.view(&b).peers.has(&a));
    w.is("PUT", &at, json!({"approval_required": false}), 200);
    assert!(n.view(&b).peers.has(&a));

    n.offline(&a);
    assert_eq!(w.get(&at)["connected"], false);
    let g = w.group("组", &[a, b]);
    // 控制器做不到时，报错而且什么都不变。
    n.sim.set_broken(true);
    w.is("DELETE", &at, Value::Null, 422);
    n.sim.set_broken(false);
    w.get(&at);
    w.is("DELETE", &at, Value::Null, 200);
    w.is("GET", &at, Value::Null, 404);
    w.is("DELETE", &at, Value::Null, 404);
    assert_eq!(w.get(&format!("/api/groups/{g}"))["peers_count"], 1);
    assert!(!n.api.store.get().unwrap().peers.contains_key(&a) && n.view(&a).peers.none());
    w.is("GET", "/api/peers/xyz", Value::Null, 404);
}

#[test]
fn approval() {
    let (n, w) = Net::new();
    let acc = format!("/api/accounts/{}", id(&w.get("/api/accounts")[0]));
    let (_, early) = n.key(&w, json!({}));
    w.is("PUT", &acc, json!({"settings": {"extra": {"peer_approval_enabled": true}}}), 200);
    assert_eq!(w.get("/api/accounts")[0]["settings"]["peer_login_expiration_enabled"], true);
    let g = w.group("组", &[]);
    let (_, key) = n.key(&w, json!({"auto_groups": [g]}));
    let a = n.sim.join(&key, "a", "linux").unwrap();
    let p = w.get(&format!("/api/peers/{a}"));
    assert_eq!((p["approval_required"].as_bool(), p["ip"].as_str()), (Some(true), Some("")));
    assert_eq!(w.get("/api/peers").as_array().unwrap().len(), 1);
    w.is("PUT", &format!("/api/peers/{a}"), json!({"name": "x"}), 412);
    let p = w.is("PUT", &format!("/api/peers/{a}"), json!({"name": "机房", "approval_required": false}), 200);
    assert_eq!((p["approval_required"].as_bool(), p["name"].as_str(), p["groups"].as_array().unwrap().len()), (Some(false), Some("机房"), 2));
    // 打开审批之前建的密钥，加入后也要先等批准。
    let b = n.join(&early, "b");
    assert_eq!(w.get(&format!("/api/peers/{b}"))["approval_required"], true);
    assert!(n.view(&b).peers.none());
    // 拒绝。
    let c = n.sim.join(&key, "c", "linux").unwrap();
    w.is("DELETE", &format!("/api/peers/{c}"), Value::Null, 200);
    w.is("GET", &format!("/api/peers/{c}"), Value::Null, 404);
}

/// 用户自己加的设备：归他所有，随他停用，随他删除。
#[test]
fn own_devices() {
    let (n, w) = Net::new();
    let (_, key) = n.key(&w, json!({}));
    let server = n.join(&key, "server");
    let g = w.group("员工设备", &[]);
    let new = w.is("POST", "/api/users", json!({"email": "user@example.com", "role": "user", "auto_groups": [g], "is_service_user": false}), 200);
    let (uid, pass) = (id(&new), new["password"].as_str().unwrap().to_string());
    let mut u = n.web();
    u.login("user@example.com", &pass);
    let mine = n.join(u.is("POST", "/api/wwg/enroll", Value::Null, 200)["key"].as_str().unwrap(), "laptop");
    let p = w.get(&format!("/api/peers/{mine}"));
    assert!(p["user_id"] == uid.as_str() && p["groups"].as_array().unwrap().iter().any(|x| x["id"] == g.as_str()));
    assert!(w.get("/api/setup-keys").as_array().unwrap().len() == 1, "个人加入码不列出来");

    // 默认只看得到自己的设备；关掉限制后也看得到能连接的。
    assert_eq!(u.get("/api/peers").as_array().unwrap().len(), 1);
    u.is("GET", &format!("/api/peers/{server}"), Value::Null, 403);
    let acc = format!("/api/accounts/{}", id(&w.get("/api/accounts")[0]));
    w.is("PUT", &acc, json!({"settings": {"regular_users_view_blocked": false}}), 200);
    assert_eq!(u.get("/api/peers").as_array().unwrap().len(), 2);
    u.is("PUT", &format!("/api/peers/{mine}"), json!({"name": "x"}), 403);
    u.is("DELETE", &format!("/api/peers/{server}"), Value::Null, 403);

    // 登录到期：断开，主人续期后恢复。
    let later = Time::now().plus_secs(86400 + 60);
    n.api.expire(later).unwrap();
    assert!(n.view(&mine).peers.none() && !n.view(&server).peers.has(&mine) && !n.view(&server).peers.none());
    assert_eq!(u.get(&format!("/api/peers/{mine}"))["login_expired"], true);
    u.is("POST", &format!("/api/wwg/peers/{server}/login"), Value::Null, 403);
    assert_eq!(u.is("POST", &format!("/api/wwg/peers/{mine}/login"), Value::Null, 200)["login_expired"], false);
    assert!(n.view(&server).peers.has(&mine));

    w.is("PUT", &format!("/api/users/{uid}"), json!({"is_blocked": true}), 200);
    assert!(n.view(&mine).peers.none());
    // 发出去还没用的个人加入码随人一起作废。
    w.is("PUT", &format!("/api/users/{uid}"), json!({"is_blocked": false}), 200);
    let mut u = n.web();
    u.login("user@example.com", &pass);
    let left = u.is("POST", "/api/wwg/enroll", Value::Null, 200)["key"].as_str().unwrap().to_string();
    w.is("DELETE", &format!("/api/users/{uid}"), Value::Null, 200);
    w.is("GET", &format!("/api/peers/{mine}"), Value::Null, 404);
    assert!(n.sim.join(&left, "ghost", "linux").is_none());
}

#[test]
fn policies() {
    let (n, w) = Net::new();
    let (_, key) = n.key(&w, json!({}));
    let (a, b, c) = (n.join(&key, "a"), n.join(&key, "b"), n.join(&key, "c"));
    let (ga, gb) = (w.group("甲", &[a]), w.group("乙", &[b]));
    let first = id(&w.get("/api/policies")[0]);
    w.is("DELETE", &format!("/api/policies/{first}"), Value::Null, 200);
    assert!(n.view(&a).peers.none(), "没有策略就谁也不通");

    let rule = |more: Value| {
        let mut r = json!({"name": "r", "enabled": true, "action": "accept", "bidirectional": false, "protocol": "tcp", "ports": ["22"], "sources": [ga], "destinations": [gb]});
        r.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        r.as_object_mut().unwrap().retain(|_, v| !v.is_null());
        json!({"name": "只许 SSH", "enabled": true, "rules": [r]})
    };
    for (more, code) in [
        (json!({"sources": []}), 422),
        (json!({"sources": ["x"]}), 422),
        (json!({"ports": ["0"]}), 422),
        (json!({"ports": ["70000"]}), 422),
        (json!({"protocol": "icmp"}), 422),
        (json!({"port_ranges": [{"start": 1, "end": 2}]}), 422),
        (json!({"protocol": "netbird-ssh", "ports": []}), 501),
        (json!({"destinationResource": {"id": b, "type": "peer"}}), 422),
        (json!({"action": "maybe"}), 422),
    ] {
        w.is("POST", "/api/policies", rule(more.clone()), code);
        assert_eq!(w.get("/api/policies"), json!([]), "{more}");
    }
    let before = *n.sim.refreshed.lock().unwrap();
    let p = w.is("POST", "/api/policies", rule(json!({})), 200);
    assert!(p["rules"][0]["sources"][0]["name"] == "甲" && p["rules"][0]["id"].is_string() && p["rules"][0].get("port_ranges").is_none());
    assert!(*n.sim.refreshed.lock().unwrap() > before);
    let (va, vb) = (n.view(&a), n.view(&b));
    assert!(va.peers.has(&b) && vb.peers.has(&a) && !va.peers.has(&c) && n.view(&c).peers.none());
    assert!(vb.rules.iter().any(|r| r.from.has(&a) && r.ports == [(22, 22)]) && va.rules.iter().all(|r| !r.from.has(&b)));

    // 改名不影响别的字段；停用以后不通。
    let at = format!("/api/policies/{}", id(&p));
    let q = w.is("PUT", &at, json!({"name": "新名字"}), 200);
    assert_eq!((q["name"].as_str(), &q["rules"][0]["id"]), (Some("新名字"), &p["rules"][0]["id"]));
    w.is("DELETE", &format!("/api/groups/{ga}"), Value::Null, 400);
    w.is("PUT", &at, json!({"enabled": false}), 200);
    assert!(n.view(&a).peers.none());

    // 合规检查：不合格的设备用不了这条策略。
    let running = |list: Value| json!({"name": "c", "description": "", "checks": {"process_check": {"processes": list}}});
    for bad in [json!([]), json!([{}]), json!([{"linux_path": "sshd"}]), json!([{"windows_path": "/x"}]), json!([{"mac_path": "/a\u{1b}b"}])] {
        w.is("POST", "/api/posture-checks", running(bad), 422);
    }
    w.is("POST", "/api/posture-checks", json!({"name": "c", "description": "", "checks": {"moon_check": {}}}), 501);
    w.is("POST", "/api/posture-checks", json!({"name": "c", "description": "", "checks": {}}), 422);
    w.is("POST", "/api/posture-checks", json!({"name": "c", "description": "", "checks": {"nb_version_check": {"min_version": "新"}}}), 422);
    let c = w.is("POST", "/api/posture-checks", json!({"name": "版本", "description": "", "checks": {"nb_version_check": {"min_version": "1.2.0"}}}), 200);
    w.is("PUT", &at, json!({"enabled": true, "source_posture_checks": [id(&c)]}), 200);
    w.is("DELETE", &format!("/api/posture-checks/{}", id(&c)), Value::Null, 400);
    assert!(!n.view(&b).peers.has(&a));
    n.api.event(Event::Info { id: a, info: Info { version: "1.10.0".into(), hostname: "主机".into(), ..Default::default() } });
    n.settle(|s| s.peers[&a].info.version == "1.10.0");
    assert!(n.view(&b).peers.has(&a));
    let program = json!([{"linux_path": " /usr/sbin/sshd ", "windows_path": "C:\\sshd.exe"}]);
    let c = w.is("POST", "/api/posture-checks", running(program), 200);
    assert_eq!(c["checks"]["process_check"]["processes"], json!([{"linux_path": "/usr/sbin/sshd", "windows_path": "C:\\sshd.exe"}]));
    w.is("PUT", &at, json!({"source_posture_checks": [id(&c)]}), 200);
    assert!(!n.view(&b).peers.has(&a) && n.view(&a).look == ["/usr/sbin/sshd"]);
    n.api.event(Event::Info { id: a, info: Info { hostname: "主机".into(), running: n.view(&a).look, ..Default::default() } });
    n.settle(|s| !s.peers[&a].info.running.is_empty());
    assert!(n.view(&b).peers.has(&a));
    assert_eq!(w.get(&format!("/api/peers/{a}"))["hostname"], "主机");
}

/// 证书检查：设备用控制台给的随机数证明以后才放行；证书过了期就收回，换随机数时请设备重新证明。
#[test]
fn certificates() {
    use crate::certs::fake::Ca;
    let (n, w) = Net::new();
    let (_, key) = n.key(&w, json!({}));
    let (a, b) = (n.join(&key, "a"), n.join(&key, "b"));
    let (ca, other) = (Ca::new("公司", None), Ca::new("别家", None));
    let check = |cas: &[&str]| json!({"name": "证书", "description": "", "checks": {"certificate_check": {"ca_certificates": cas}}});
    for bad in [check(&[]), check(&["x"]), check(&[&ca.pem, "-----BEGIN PRIVATE KEY-----"]), check(&[&"x".repeat(9000)]), check(&[ca.pem.as_str(); 11])] {
        w.is("POST", "/api/posture-checks", bad, 422);
    }
    assert!(n.view(&a).prove.is_none());
    let c = w.is("POST", "/api/posture-checks", check(&[&ca.pem]), 200);
    assert_eq!(c["checks"]["certificate_check"]["ca_certificates"], json!([ca.pem]));
    let p = &w.get("/api/policies")[0];
    let rule = json!({"name": "r", "enabled": true, "action": "accept", "protocol": "all", "bidirectional": false,
        "sourceResource": {"id": a.to_string(), "type": "peer"}, "destinationResource": {"id": b.to_string(), "type": "peer"}});
    w.is("PUT", &format!("/api/policies/{}", id(p)), json!({"rules": [rule], "source_posture_checks": [id(&c)]}), 200);
    let want = n.view(&a).prove.unwrap();
    assert!(want.cas == [ca.pem.clone()] && want.nonce != [0; 32] && n.view(&b).prove.is_none());
    assert!(!n.view(&b).peers.has(&a));

    let say = |by: &Ca, edit: fn(&mut rcgen::CertificateParams)| {
        let all = vec![by.prove(&a, &want.nonce, &[], edit)];
        n.api.event(Event::Proofs { id: a, proofs: Proofs { nonce: want.nonce, all } });
    };
    say(&other, |_| {});
    say(&ca, |_| {});
    n.settle(|s| !s.peers[&a].certs.is_empty());
    assert!(n.view(&b).peers.has(&a));
    // 存着的资格重启后还在；到了时候就收回，设备也会被要求重新证明。
    let (st, now) = (n.api.store.get().unwrap(), Time::now());
    let until = *st.peers[&a].certs.values().next().unwrap();
    assert!(until > now.plus_secs(3600) && until <= now.plus_secs(13 * 3600), "{until:?}");
    let next = n.api.expire(now).unwrap().unwrap();
    assert!(next <= Certs::next(now), "{next:?}");
    n.api.expire(until).unwrap();
    assert!(n.api.store.get().unwrap().peers[&a].certs.is_empty() && !n.view(&b).peers.has(&a));
    // 证书撤掉了：设备会再说一次，这回是空的。
    say(&ca, |_| {});
    n.settle(|s| !s.peers[&a].certs.is_empty());
    n.api.event(Event::Proofs { id: a, proofs: Proofs { nonce: want.nonce, all: vec![] } });
    n.settle(|s| s.peers[&a].certs.is_empty());
    assert!(!n.view(&b).peers.has(&a));
}

#[test]
fn places() {
    let (n, w) = Net::new();
    let (_, key) = n.key(&w, json!({}));
    let (a, b) = (n.join(&key, "a"), n.join(&key, "b"));
    let geo = |action: &str, at: Value| json!({"name": "地区", "description": "", "checks": {"geo_location_check": {"action": action, "locations": at}}});
    // 没有数据库时说清楚，不悄悄放过。
    for path in ["locations/countries", "locations/countries/DE/cities"] {
        w.is("GET", &format!("/api/{path}"), Value::Null, 412);
    }
    w.is("POST", "/api/posture-checks", geo("allow", json!([{"country_code": "DE"}])), 412);
    assert_eq!(w.get("/api/wwg/geo")["installed"], false);
    n.settle(|s| s.peers[&a].from.is_some());
    assert_eq!(w.get(&format!("/api/peers/{a}"))["country_code"], "");

    let put = |kind: &str| {
        std::fs::write(n.dir.0.join(crate::GEO_UPLOAD), build(kind, 28, &SAMPLE)).unwrap();
        n.api.update_geo(None)
    };
    put("Test-Country").unwrap();
    w.is("GET", "/api/locations/countries/JP/cities", Value::Null, 412);
    w.is("POST", "/api/posture-checks", geo("allow", json!([{"country_code": "DE", "city_name": "Berlin"}])), 412);
    put("Test-City").unwrap();
    assert_eq!(w.get("/api/locations/countries")[1], json!({"country_code": "DE", "country_name": "Germany"}));
    assert_eq!(w.get("/api/locations/countries/jp/cities")[0], json!({"city_name": "Osaka", "geoname_id": 1_853_909}));
    assert_eq!(w.get("/api/locations/countries/FR/cities"), json!([]));

    // 设备换到别处，位置和策略都跟着变。
    let moved = |id: &NodeId, ip: &str| {
        let ip: std::net::IpAddr = ip.parse().unwrap();
        n.api.event(Event::Online { id: *id, from: Some(ip) });
        n.settle(|s| s.peers[id].from == Some(ip));
    };
    moved(&b, "2001:db8::1");
    moved(&a, "198.51.100.70");
    let p = w.get(&format!("/api/peers/{a}"));
    assert_eq!((p["country_code"].as_str(), p["city_name"].as_str(), p["geoname_id"].as_u64()), (Some("DE"), Some("Frankfurt am Main"), Some(0)));
    assert_eq!(p["connection_ip"], "198.51.100.70");
    for (bad, code) in [(json!([]), 422), (json!([{"country_code": "德国"}]), 422), (json!([{"city_name": "Berlin"}]), 422)] {
        w.is("POST", "/api/posture-checks", geo("allow", bad), code);
    }
    let c = w.is("POST", "/api/posture-checks", geo("allow", json!([{"country_code": "jp", "city_name": "Osaka"}])), 200);
    assert_eq!(c["checks"]["geo_location_check"]["locations"], json!([{"country_code": "JP", "city_name": "Osaka"}]));
    let policy = w.get("/api/policies")[0]["id"].as_str().unwrap().to_string();
    let all = w.all();
    let rule = json!({"name": "单向", "enabled": true, "action": "accept", "bidirectional": false, "protocol": "all", "sources": [all], "destinations": [all]});
    w.is("PUT", &format!("/api/policies/{policy}"), json!({"source_posture_checks": [id(&c)], "rules": [rule]}), 200);
    // b 在大阪，可以去找 a；a 在法兰克福，不能去找 b。
    let may = |from: &NodeId, to: &NodeId| n.view(to).rules.iter().any(|r| r.from.has(from));
    assert!(may(&b, &a) && !may(&a, &b));
    let before = *n.sim.refreshed.lock().unwrap();
    moved(&a, "2001:db8::2");
    assert!(may(&a, &b) && *n.sim.refreshed.lock().unwrap() > before);
    // 换成只有国家的数据，这项检查就没法判断了。
    assert!(put("Test-Country").is_err() && may(&a, &b));
    // 不知道从哪里连来的，不能放行。
    n.api.event(Event::Online { id: a, from: None });
    n.settle(|s| s.peers[&a].from.is_none());
    assert!(!may(&a, &b));

    let (u, _) = n.user(&w, "user");
    assert_eq!(u.get("/api/wwg/geo")["type"], "Test-City");
    u.is("POST", "/api/wwg/geo", json!({"cities": true}), 403);
    u.is("GET", "/api/locations/countries", Value::Null, 403);
}

#[test]
fn networks_and_routes() {
    let (n, w) = Net::new();
    let (_, key) = n.key(&w, json!({}));
    let (a, gw) = (n.join(&key, "a"), n.join(&key, "gw"));
    let (all, lan) = (w.all(), w.group("内网", &[]));
    let net = w.is("POST", "/api/networks", json!({"name": "办公室", "description": "x"}), 200);
    w.is("POST", "/api/networks", json!({"name": "办公室"}), 409);
    let at = format!("/api/networks/{}", id(&net));
    let res = |address: &str| json!({"name": address, "address": address, "enabled": true, "groups": [lan]});
    let pool = w.get("/api/accounts")[0]["settings"]["network_range"].as_str().unwrap().to_string();
    for bad in ["", "abc", "10.0.0.0/33", "0.0.0.0/0", &pool, "127.0.0.1"] {
        w.is("POST", &format!("{at}/resources"), res(bad), 422);
    }
    for (address, kind, shown) in
        [("192.168.50.9", "host", "192.168.50.9"), ("192.168.60.7/24", "subnet", "192.168.60.0/24"), ("*.Corp.example", "domain", "*.corp.example")]
    {
        let r = w.is("POST", &format!("{at}/resources"), res(address), 200);
        assert_eq!((r["type"].as_str(), r["address"].as_str(), r["groups"][0]["name"].as_str()), (Some(kind), Some(shown), Some("内网")));
    }
    w.is("POST", &format!("{at}/resources"), res("192.168.50.9"), 409);
    w.is("POST", &format!("{at}/routers"), json!({"metric": 10, "enabled": true, "masquerade": true}), 422);
    w.is("POST", &format!("{at}/routers"), json!({"peer": gw, "peer_groups": [all], "metric": 10, "enabled": true, "masquerade": true}), 422);
    let r = w.is("POST", &format!("{at}/routers"), json!({"peer": gw, "peer_groups": null, "metric": 10, "enabled": true, "masquerade": true}), 200);
    assert_eq!(w.get("/api/networks/routers").as_array().unwrap().len(), 1);
    assert!(n.view(&a).reach.is_empty(), "没有策略放行就看不到");

    let policy = json!({"name": "进内网", "enabled": true, "rules": [{"name": "r", "enabled": true, "action": "accept", "bidirectional": false, "protocol": "all", "sources": [all], "destinations": [lan]}]});
    let p = w.is("POST", "/api/policies", policy, 200);
    let (va, vg) = (n.view(&a), n.view(&gw));
    assert_eq!((va.reach.len(), vg.forward.len()), (3, 3));
    assert!(va.reach.iter().all(|r| r.via == [(gw, 10)]) && vg.reach.is_empty());
    let shown = w.get(&at);
    assert_eq!(
        (shown["policies"][0].as_str(), shown["routing_peers_count"].as_u64(), shown["resources"].as_array().unwrap().len()),
        (Some(id(&p).as_str()), Some(1), 3)
    );
    // 改成按组选路由设备时，原来的单台作废。
    let r2 = w.is("PUT", &format!("{at}/routers/{}", id(&r)), json!({"peer_groups": [all]}), 200);
    assert!(r2.get("peer").is_none() && r2["metric"] == 10);
    w.is("PUT", &format!("{at}/routers/{}", id(&r)), json!({"peer": gw}), 200);
    w.is("DELETE", &format!("/api/peers/{gw}"), Value::Null, 412);

    // 旧式路由。
    let route = json!({"description": "", "network_id": "旧", "enabled": true, "peer": gw, "network": "172.30.0.0/16", "metric": 9999, "masquerade": true, "groups": [all], "keep_route": false});
    let mut own = route.clone();
    own["network"] = pool.clone().into();
    w.is("POST", "/api/routes", own, 422);
    let r = w.is("POST", "/api/routes", route, 200);
    assert_eq!(r["network_type"], "IPv4");
    assert_eq!(n.view(&a).reach.len(), 4);
    let r = w.is("PUT", &format!("/api/routes/{}", id(&r)), json!({"domains": ["git.example"], "keep_route": true}), 200);
    assert!(r["network_type"] == "Domain" && r.get("network").is_none());
    w.is("DELETE", &format!("/api/routes/{}", id(&r)), Value::Null, 200);

    w.is("DELETE", &at, Value::Null, 200);
    assert!(n.view(&a).reach.is_empty());
    assert_eq!(w.get(&format!("/api/groups/{lan}"))["resources_count"], 0);
}

#[test]
fn exits_and_dns() {
    let (n, w) = Net::new();
    let (_, key) = n.key(&w, json!({}));
    let (a, x, y) = (n.join(&key, "a"), n.join(&key, "x"), n.join(&key, "y"));
    let all = w.all();
    let exit = |name: &str, peer: NodeId| json!({"name": name, "description": "", "enabled": true, "auto_apply": true, "peers": [{"peer_id": peer, "metric": 100, "enabled": true}]});
    let e = w.is("POST", "/api/exit-nodes", exit("东京", x), 200);
    w.is("POST", "/api/exit-nodes", exit("东京", y), 409);
    w.is("POST", "/api/exit-nodes", exit("大阪", x), 422);
    let f = w.is("POST", "/api/exit-nodes", exit("大阪", y), 200);
    let policy = |id: &str| {
        json!({"name": "用出口", "enabled": true, "rules": [{"name": "r", "enabled": true, "action": "accept", "bidirectional": false, "protocol": "all",
        "sources": [all], "destinationResource": {"id": id, "type": "exit_node"}}]})
    };
    assert!(n.view(&a).exits.is_empty());
    w.is("POST", "/api/policies", policy("nope"), 422);
    w.is("POST", "/api/policies", policy(&id(&e)), 200);
    let v = n.view(&a);
    assert!(v.exits.len() == 1 && v.exits[0].name == "东京" && v.exits[0].global && v.exits[0].via == [(x, 100)]);

    // 自定义路由表：只有路由表用到的出口不能选作全局出口。
    let table = |via: &str, nets: Value| json!({"name": format!("去 {via}"), "enabled": true, "networks": nets, "via": via, "groups": [all]});
    w.is("POST", "/api/wwg/exit-routes", table("nope", json!(["203.0.113.0/24"])), 422);
    w.is("POST", "/api/wwg/exit-routes", table("direct", json!(["0.0.0.0/0"])), 422);
    w.is("POST", "/api/wwg/exit-routes", table("direct", json!(["192.168.0.0/16"])), 422);
    let t = w.is("POST", "/api/wwg/exit-routes", table(&id(&f), json!(["203.0.112.0/20", "203.0.112.0/20"])), 200);
    assert_eq!(t["networks"], json!(["203.0.112.0/20"]));
    w.is("POST", "/api/wwg/exit-routes", table("direct", json!(["203.0.112.0/20"])), 422);
    w.is("POST", "/api/wwg/exit-routes", table("direct", json!(["203.0.113.0/24"])), 200);
    let v = n.view(&a);
    assert_eq!(v.table.len(), 2);
    assert!(v.exits.iter().any(|e| e.name == "大阪" && !e.global) && v.exits.iter().any(|e| e.name == "东京" && e.global));
    w.is("DELETE", &format!("/api/exit-nodes/{}", id(&f)), Value::Null, 400);
    w.is("DELETE", &format!("/api/exit-nodes/{}", id(&e)), Value::Null, 400);
    w.is("DELETE", &format!("/api/peers/{x}"), Value::Null, 412);

    let ns = |more: Value| {
        let mut v = json!({"name": "公司", "description": "", "nameservers": [{"ip": "10.9.0.53", "ns_type": "udp", "port": 53}], "enabled": true, "groups": [all], "primary": false,
            "domains": ["Corp.example."], "search_domains_enabled": true});
        v.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        v
    };
    w.is("POST", "/api/dns/nameservers", ns(json!({"primary": true})), 422);
    w.is("POST", "/api/dns/nameservers", ns(json!({"nameservers": []})), 422);
    w.is("POST", "/api/dns/nameservers", ns(json!({"domains": []})), 422);
    assert_eq!(w.is("POST", "/api/dns/nameservers", ns(json!({})), 200)["domains"], json!(["corp.example"]));
    let z = w.is(
        "POST",
        "/api/dns/zones",
        json!({"name": "内部", "domain": "int.example", "enabled": true, "enable_search_domain": false, "distribution_groups": [all]}),
        200,
    );
    let at = format!("/api/dns/zones/{}/records", id(&z));
    let rec = |name: &str, kind: &str, content: &str| json!({"name": name, "type": kind, "content": content, "ttl": 300});
    w.is("POST", &at, rec("git.other.example", "A", "10.1.1.1"), 422);
    w.is("POST", &at, rec("git.int.example", "A", "::1"), 422);
    let r = w.is("POST", &at, rec("git.int.example", "A", "10.1.1.1"), 200);
    w.is("POST", &at, rec("git.int.example", "A", "10.1.1.1"), 409);
    w.is("POST", &at, rec("git.int.example", "CNAME", "a.int.example"), 409);
    w.is("PUT", &format!("{at}/{}", id(&r)), json!({"content": "10.1.1.2"}), 200);
    let d = n.view(&a).dns;
    assert!(d.managed && d.servers.len() == 1 && d.servers[0].search && d.zones[0].records[0].2 == "10.1.1.2");
    assert_eq!(w.get("/api/dns/zones")[0]["records"].as_array().unwrap().len(), 1);
    // 整个域名区改名而记录留在外面时不许。
    w.is("PUT", &format!("/api/dns/zones/{}", id(&z)), json!({"domain": "else.example"}), 422);
    w.is("DELETE", &format!("{at}/{}", id(&r)), Value::Null, 200);
    let g = w.group("不管", &[a]);
    w.is("PUT", "/api/dns/settings", json!({"disabled_management_groups": [g]}), 200);
    assert!(!n.view(&a).dns.managed && n.view(&x).dns.managed);
}

#[test]
fn settings_and_audit() {
    let (n, w) = Net::new();
    let v = w.get("/api/accounts");
    let at = format!("/api/accounts/{}", id(&v[0]));
    for bad in [
        json!({"peer_login_expiration": 60}),
        json!({"peer_inactivity_expiration": 1}),
        json!({"dns_domain": "x"}),
        json!({"ipv6_enabled_groups": ["x"]}),
        json!({"network_range": "8.8.8.0/24"}),
        json!({"network_range": "10.0.0.0/31"}),
    ] {
        w.is("PUT", &at, json!({"settings": bad}), 422);
    }
    assert_eq!(w.get("/api/accounts"), v, "没有成功的修改不留痕迹");
    let new = w.is("PUT", &at, json!({"settings": {"dns_domain": "Home.Arpa.", "network_range": "10.77.0.0/16", "ipv6_enabled_groups": []}}), 200);
    assert_eq!((new["settings"]["dns_domain"].as_str(), new["settings"]["network_range"].as_str()), (Some("home.arpa"), Some("10.77.0.0/16")));
    let (_, key) = n.key(&w, json!({}));
    let a = n.join(&key, "a");
    let p = w.get(&format!("/api/peers/{a}"));
    assert!(p["dns_label"] == "a.home.arpa" && p["ip"].as_str().unwrap().starts_with("10.77.") && p.get("ipv6").is_none() && !n.view(&a).ipv6);
    // 设备域名也能用来打开控制台。
    let by_name = Web { at: n.at, cookie: w.cookie.clone(), extra: "Host: a.home.arpa:8443\r\n".into() };
    by_name.get("/api/groups");
    w.is("DELETE", &at, Value::Null, 412);

    let s = w.get("/api/wwg/settings");
    assert_eq!((s["fec"].as_str(), s["addrs"][0].as_str()), (Some("auto"), Some("udp://192.0.2.1:4433")));
    w.is("PUT", "/api/wwg/settings", json!({"fec": "maybe"}), 422);
    w.is("PUT", "/api/wwg/settings", json!({"carriers": {"kinds": ["pigeon"]}}), 422);
    let s2 = w.is("PUT", "/api/wwg/settings", json!({"fec": "off", "rotate_days": 3}), 200);
    assert!(s2["fec"] == "off" && s2["rotate_days"] == 3 && s2["carriers"] == s["carriers"]);
    let s3 = w.is("POST", "/api/wwg/rotate", Value::Null, 200);
    assert_ne!(s3["last_rotated"], s["last_rotated"]);

    w.group("<b>组</b>", &[a]);
    let log = w.get("/api/events/audit");
    let codes: Vec<&str> = log.as_array().unwrap().iter().map(|e| e["activity_code"].as_str().unwrap()).collect();
    for want in [
        "account.create",
        "dashboard.login",
        "setupkey.add",
        "peer.setupkey.add",
        "account.dns.domain.update",
        "wwg.settings.update",
        "wwg.key.rotate",
        "group.add",
    ] {
        assert!(codes.contains(&want), "{want} 不在 {codes:?}");
    }
    let e = &log[0];
    assert!(e["activity_code"] == "group.add" && e["initiator_email"] == "root@example.com" && e["meta"]["name"] == "<b>组</b>", "{e}");
    assert_eq!(w.get("/api/events/audit?limit=2").as_array().unwrap().len(), 2);

    for path in
        ["peers/x/temporary-access", "peers/x/edr/bypass", "agent-network/policies", "reverse-proxies/services", "events/proxy", "integrations/google-idp"]
    {
        w.is("GET", &format!("/api/{path}"), Value::Null, 501);
    }
    w.is("GET", "/api/nothing", Value::Null, 404);
    // 页面和接口分开；页面带内容安全策略。
    let page = w.raw("GET", "/peers/abc", "");
    assert!(page.code == 200 && page.head.contains("Content-Security-Policy: default-src 'none'") && page.head.contains("text/html"));
    assert_eq!(w.raw("GET", "/assets/old.js", "").code, 404);
}

/// 流量记录：谁要上报、两端和策略怎样认出来、分段合并、筛选。
#[test]
fn traffic_log() {
    let (n, w) = Net::new();
    let (user, _) = n.user(&w, "user");
    let (_, key) = n.key(&w, json!({}));
    let [web, pc, gw] = ["web", "pc", "gw"].map(|x| n.join(&key, x));
    let old = w.get("/api/policies");
    w.is("DELETE", &format!("/api/policies/{}", id(&old[0])), Value::Null, 200);
    let [servers, staff] = [w.group("服务器", &[web, gw]), w.group("员工", &[pc])];
    let net = id(&w.is("POST", "/api/networks", json!({"name": "机房"}), 200));
    let res = |name: &str, at: &str| {
        id(&w.is("POST", &format!("/api/networks/{net}/resources"), json!({"name": name, "address": at, "enabled": true, "groups": []}), 200))
    };
    let (lan, db, wiki) = (res("网段", "10.9.0.0/16"), res("数据库", "10.9.0.7"), res("文档", "*.corp.example"));
    let rule = |action: &str, ports: Value, to: Value| {
        let mut r = json!({"name": "r", "enabled": true, "action": action, "bidirectional": false, "protocol": "tcp", "ports": ports, "sources": [staff]});
        r.as_object_mut().unwrap().extend(to.as_object().unwrap().clone());
        r
    };
    let policy = |name: &str, rules: Value| id(&w.is("POST", "/api/policies", json!({"name": name, "enabled": true, "rules": rules}), 200));
    let ssh = policy("登录服务器", json!([rule("accept", json!(["22"]), json!({"destinations": [servers]}))]));
    let no = policy("不许远程桌面", json!([rule("drop", json!(["3389"]), json!({"destinations": [servers]}))]));
    let sql = policy("查数据库", json!([rule("accept", json!(["5432"]), json!({"destinationResource": {"id": db, "type": "host"}}))]));

    let at = "/api/events/network-traffic";
    let addr = |x: &NodeId| n.sim.addrs(x)[0];
    let base = Time::now().0 as u64 - 60_000;
    let flow = |id: u64, from: IpAddr, to: IpAddr, port: u16| Flow {
        id,
        peer: pc,
        from: (from, 40_000),
        to: (to, port),
        proto: 6,
        ours: false,
        since: base + id * 1000,
        until: base + id * 1000 + 500,
        start: true,
        end: false,
        drops: 0,
        rx: (2, 200),
        tx: (1, 1000),
        name: String::new(),
    };
    let login = flow(1, addr(&pc), addr(&web), 22);
    // 没有打开时不收，也不下发；只有要记的组才收。
    n.sim.flows(&web, std::slice::from_ref(&login));
    assert!(n.view(&web).log.is_none() && w.get(at)["total_records"] == 0);
    let account = format!("/api/accounts/{}", id(&w.get("/api/accounts")[0]));
    let set = |on: bool, groups: Value, code: u16| {
        let extra = json!({"network_traffic_logs_enabled": on, "network_traffic_logs_groups": groups, "network_traffic_packet_counter_enabled": true});
        w.is("PUT", &account, json!({"settings": {"extra": extra}}), code)
    };
    set(true, json!(["x"]), 422);
    let some = w.group("要记的", &[web, gw]);
    set(true, json!([some]), 200);
    assert!(n.view(&web).log.is_some_and(|l| l.sizes) && n.view(&pc).log.is_none());
    w.is("DELETE", &format!("/api/groups/{some}"), Value::Null, 400);

    n.sim.flows(&pc, &[Flow { ours: true, peer: web, ..login.clone() }]);
    n.sim.flows(&web, &[login.clone(), Flow { drops: 3, end: true, tx: (0, 0), ..flow(2, addr(&pc), addr(&web), 3389) }]);
    let ip = |s: &str| s.parse::<IpAddr>().unwrap();
    let inner = [
        flow(3, addr(&pc), ip("10.9.0.7"), 5432),
        flow(4, addr(&pc), ip("10.9.8.8"), 80),
        Flow { name: "Wiki.corp.example".into(), ..flow(5, addr(&pc), ip("10.9.0.9"), 443) },
    ];
    n.sim.flows(&gw, &inner);
    n.sim.flows(&web, &[Flow { start: false, end: true, since: base + 1500, until: base + 30_000, rx: (1, 100), ..login.clone() }]);
    // 时钟快了的设备。
    n.sim.flows(
        &gw,
        &[Flow {
            proto: 1,
            from: (addr(&gw), 0),
            to: (addr(&pc), 0),
            ours: true,
            since: base + 9_000_000,
            until: base + 9_000_000,
            ..flow(9, addr(&gw), addr(&pc), 0)
        }],
    );
    let end = Instant::now() + Duration::from_secs(5);
    let all = loop {
        let v = w.get(at);
        if v["total_records"] == 6 && v["data"][5]["num_of_ends"] == 1 {
            break v;
        }
        assert!(Instant::now() < end, "{v}");
        std::thread::sleep(Duration::from_millis(5));
    };
    assert!((all["page"].as_u64(), all["page_size"].as_u64(), all["total_pages"].as_u64()) == (Some(1), Some(1000), Some(1)));
    let rows = all["data"].as_array().unwrap();
    let [ping, wiki_row, lan_row, sql_row, rdp, ssh_row] = &rows[..] else { panic!("{all}") };
    let ends = |r: &Value| (r["source"]["name"].clone(), r["destination"]["type"].clone(), r["destination"]["id"].clone(), r["policy"]["id"].clone());
    let peer = |x: &NodeId| json!(x);
    assert_eq!(ends(ssh_row), (json!("pc"), json!("PEER"), peer(&web), json!(ssh)));
    assert_eq!(ends(rdp), (json!("pc"), json!("PEER"), peer(&web), json!(no)));
    assert_eq!(ends(sql_row), (json!("pc"), json!("HOST_RESOURCE"), json!(db), json!(sql)));
    assert_eq!(ends(lan_row), (json!("pc"), json!("SUBNET_RESOURCE"), json!(lan), json!("")));
    assert_eq!(ends(wiki_row), (json!("pc"), json!("DOMAIN_RESOURCE"), json!(wiki), json!("")));
    assert_eq!(ends(ping), (json!("gw"), json!("PEER"), peer(&pc), json!("")));
    assert!(ping["direction"] == "EGRESS" && ping["icmp"]["type"] == 8 && ping["destination"]["address"] == addr(&pc).to_string());
    assert!(Time::parse(ping["window_end"].as_str().unwrap()).unwrap() <= Time::now());
    // 分两次报的合成一条。
    assert_eq!((&ssh_row["rx_bytes"], &ssh_row["tx_bytes"], &ssh_row["rx_packets"]), (&json!(300), &json!(2000), &json!(3)));
    let kinds = |r: &Value| r["events"].as_array().unwrap().iter().map(|e| e["type"].as_str().unwrap().to_string()).collect::<Vec<_>>();
    assert_eq!((kinds(ssh_row), kinds(rdp)), (vec!["TYPE_START".into(), "TYPE_END".into()], vec!["TYPE_START".into(), "TYPE_DROP".into(), "TYPE_END".into()]));
    assert!(
        ssh_row["destination"]["address"] == format!("{}:22", addr(&web))
            && ssh_row["destination"]["dns_label"] == "web.wwg.internal"
            && rdp["num_of_drops"] == 3
    );

    let count = |q: &str| w.get(&format!("{at}?{q}"))["total_records"].as_u64().unwrap();
    let since = Time(base as i64 + 3000);
    for (q, want) in [
        (format!("reporter_id={web}"), 2),
        (format!("source_id={pc}"), 5),
        (format!("destination_id={db}"), 1),
        ("protocol=1".into(), 1),
        ("protocol=17".into(), 0),
        ("type=TYPE_DROP".into(), 1),
        ("type=TYPE_END".into(), 2),
        ("connection_type=ROUTED".into(), 3),
        ("connection_type=P2P&direction=INGRESS".into(), 2),
        ("direction=DIRECTION_UNKNOWN".into(), 0),
        ("search=WIKI.corp".into(), 1),
        ("search=10.9.8.8:80".into(), 1),
        (format!("start_date={since}"), 4),
        (format!("end_date={since}"), 3),
        ("user_id=x".into(), 0),
    ] {
        assert_eq!(count(&q), want, "{q}");
    }
    let page = w.get(&format!("{at}?page=2&page_size=4"));
    assert!(page["total_pages"] == 2 && page["data"].as_array().unwrap()[..] == rows[4..], "{page}");
    for bad in ["page=0", "page_size=x", "protocol=300", "type=x", "start_date=x", "direction=up"] {
        w.is("GET", &format!("{at}?{bad}"), Value::Null, 422);
    }
    user.is("GET", at, Value::Null, 403);

    // 关掉以后不再收，已有的还能看。
    set(false, json!([some]), 200);
    assert!(n.view(&web).log.is_none());
    n.sim.flows(&web, &[flow(7, addr(&pc), addr(&web), 22)]);
    let (_, more) = n.key(&w, json!({}));
    n.join(&more, "later");
    assert_eq!(w.get(at)["total_records"], 6);
    let log = w.get("/api/events/audit");
    let codes: Vec<&str> = log.as_array().unwrap().iter().filter_map(|e| e["activity_code"].as_str()).filter(|c| c.starts_with("wwg.traffic")).collect();
    assert_eq!(codes, ["wwg.traffic.disable", "wwg.traffic.enable"]);
}

/// 前面有反向代理时，按它报的来客地址限制猜密码，不能一个人猜错把大家都锁在外面。
#[test]
fn behind_a_proxy() {
    let (sim, dir) = (Sim::new(), Temp::new());
    let api = Api::open(&dir.0, sim, Options { proxied: true, hosts: vec!["wwg.example".into()], ..Default::default() }).unwrap();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let at = l.local_addr().unwrap();
    let a = api.clone();
    std::thread::spawn(move || a.serve(l));
    let from = |chain: &str| Web { at, cookie: String::new(), extra: format!("X-WWG: 1\r\nHost: WWG.example\r\nX-Forwarded-For: {chain}\r\n") };
    let mut w = from("203.0.113.1");
    w.is("POST", "/api/setup", json!({"email": "a@example.com", "password": PASS, "setup_code": api.setup_code()}), 200);
    let bad = |w: &Web| w.call("POST", "/api/wwg/login", json!({"email": "a@example.com", "password": "x"})).code;
    let codes: Vec<u16> = (0..7).map(|i| bad(&from(&format!("10.0.0.{i}, 203.0.113.9")))).collect();
    assert!(codes.contains(&429), "自己写的地址不能绕过限制：{codes:?}");
    let a = w.call("POST", "/api/wwg/login", json!({"email": "a@example.com", "password": PASS}));
    assert!(a.code == 200 && a.head.contains("; Secure"), "{}", a.head);
    w.keep(&a);
    let log = w.get("/api/events/audit");
    assert!(log[0]["meta"]["ip"] == "203.0.113.1" && log[1]["meta"]["ip"] == "203.0.113.9", "{log}");
}

/// 控制台没开着时，命令行加减的成员在启动后对上。
#[test]
fn restart() {
    let (n, w) = Net::new();
    let (_, key) = n.key(&w, json!({"ephemeral": true}));
    let (a, b) = (n.join(&key, "a"), n.join(&key, "b"));
    let g = w.group("组", &[a, b]);
    n.sim.detach();
    let make = Command::NewCode { minutes: 5, once: false, max: None, approve: true, tags: vec![], note: String::new() };
    let Reply::Code { code } = n.sim.direct(make) else { panic!() };
    n.sim.direct(Command::Kick { nodes: vec![a.to_string()] });
    let c = n.sim.join(&code.code, "c", "linux").unwrap();
    assert!(n.api.store.get().unwrap().peers.contains_key(&a));
    let fresh = Api::open(&n.dir.0, n.sim.clone(), Options::default()).unwrap();
    let end = Instant::now() + Duration::from_secs(5);
    while !fresh.synced.load(std::sync::atomic::Ordering::Relaxed) {
        assert!(Instant::now() < end);
        std::thread::sleep(Duration::from_millis(5));
    }
    let st = fresh.store.get().unwrap();
    assert!(st.peers.contains_key(&b) && st.peers.contains_key(&c) && !st.peers.contains_key(&a) && st.groups[&g].peers.len() == 1);
    // 临时设备真的离线 10 分钟才清。
    fresh.absorb(vec![Event::Offline { id: b }]).unwrap();
    let next = fresh.expire(Time::now().plus_secs(300)).unwrap().expect("还有要等的事");
    assert!(next <= Time::now().plus_secs(601));
    fresh.expire(Time::now().plus_secs(601)).unwrap();
    assert!(!fresh.store.get().unwrap().peers.contains_key(&b));
}

fn events(r: &mut BufReader<TcpStream>, most: usize) -> Vec<(String, Value)> {
    let (mut out, mut name) = (vec![], String::new());
    for line in r.lines() {
        let line = line.unwrap();
        if let Some(n) = line.strip_prefix("event: ") {
            name = n.into();
        } else if let Some(d) = line.strip_prefix("data: ") {
            out.push((name.clone(), serde_json::from_str(d).unwrap()));
            if out.len() == most || name == "end" {
                break;
            }
        }
    }
    out
}

#[test]
fn live_metrics() {
    let (n, w) = Net::new();
    assert_eq!(events(&mut w.send("GET", "/api/wwg/live", ""), 1)[0].1["bps"], 0); // 一台设备也没有
    let (_, key) = n.key(&w, json!({}));
    let mut ids: Vec<NodeId> = (0..5).map(|i| n.join(&key, &format!("n{i}"))).collect();
    ids.sort(); // 模拟的线路按编号的次序定，头两台之间总是通的
    // 没有人看时不请设备报，报来的也不留。
    assert!(n.sim.watched().is_empty());
    n.api.metrics(&ids[0], 1, vec![(ids[1], LinkStats { up: true, ..Default::default() })]);
    assert!(n.api.live.peer(&ids[0], &ids, None)[1]["up"] == false);
    // 有设备在线，还没有报上来：不说是 0。
    let t = &events(&mut w.send("GET", "/api/wwg/live", ""), 1)[0].1;
    assert!(t["bps"].is_null() && t["links_up"].is_null() && t["t"].is_i64(), "{t}");
    n.sim.metrics();

    let mut r = w.send("GET", "/api/wwg/live?peers=1", "");
    let got = events(&mut r, 5);
    let t = &got[4].1;
    assert!(got[0].0 == "tick" && t["bps"].as_u64().unwrap() > 0 && t["links_up"].as_u64().unwrap() > 2, "{t}");
    assert!(t["peers"].as_object().unwrap().len() == 5 && t["busiest"][0]["tx_bps"].is_u64(), "{t}");
    assert_eq!(n.sim.watched().len(), 5);
    let mut r2 = w.send("GET", &format!("/api/wwg/live/peers/{}?detail={}", ids[0], ids[1]), "");
    let got = events(&mut r2, 3);
    let links = got[2].1["links"].as_array().unwrap();
    assert_eq!(links.len(), 4);
    let up = links.iter().find(|l| l["peer"] == ids[1].to_string()).unwrap();
    assert!(up["up"] == true && up["paths"][0]["kind"].is_string() && up["rtt_ms"].as_f64().unwrap() > 0.0, "{up}");
    n.offline(&ids[0]);
    assert!(events(&mut r2, 2)[1].1["links"].is_null());

    // 关掉页面以后，请求到期就不再续。
    drop((r, r2));
    let end = Instant::now() + Duration::from_secs(12);
    while !n.sim.watched().is_empty() {
        assert!(Instant::now() < end, "没有人看了还在请设备上报");
        std::thread::sleep(Duration::from_millis(100));
    }
    let (u, _) = n.user(&w, "user");
    u.is("GET", &format!("/api/wwg/live/peers/{}", ids[1]), Value::Null, 403);
}

#[test]
fn speed_tests() {
    let (n, w) = Net::new();
    let (_, key) = n.key(&w, json!({}));
    let (a, b, c) = (n.join(&key, "a"), n.join(&key, "b"), n.join(&key, "c"));
    let ask = |from: NodeId, to: NodeId, seconds: u32| json!({"from": from, "to": to, "direction": "up", "seconds": seconds});
    w.is("POST", "/api/wwg/speedtests", ask(a, a, 5), 422);
    w.is("POST", "/api/wwg/speedtests", ask(a, b, 2), 422);
    w.is("POST", "/api/wwg/speedtests", ask(a, b, 60), 422);
    let t = w.is("POST", "/api/wwg/speedtests", ask(a, b, 3), 201);
    assert_eq!((t["status"].as_str(), t["samples"].as_array().unwrap().len()), (Some("running"), 0));
    w.is("POST", "/api/wwg/speedtests", ask(c, b, 3), 409);
    let at = format!("/api/wwg/speedtests/{}", id(&t));
    w.is("DELETE", &at, Value::Null, 409);
    let got = events(&mut w.send("GET", &format!("{at}/live"), ""), 999);
    let (name, last) = got.last().unwrap();
    assert!(name == "end" && last["status"] == "done" && last["up"]["rate"].as_f64().unwrap() > 0.0 && last["down"].is_null(), "{last}");
    assert_eq!((got.len() - 1, last["samples"].as_array().unwrap().len()), (16, 16));

    let t2 = w.is("POST", "/api/wwg/speedtests", ask(c, b, 30), 201);
    let at2 = format!("/api/wwg/speedtests/{}", id(&t2));
    assert_eq!(w.is("POST", &format!("{at2}/cancel"), Value::Null, 200)["status"], "canceled");
    n.offline(&c);
    w.is("POST", "/api/wwg/speedtests", ask(c, b, 3), 412);
    // 结果在重启后还在，过程也在。
    let again = Tests::open(&n.dir.0).unwrap();
    assert_eq!(again.get(&id(&t)).unwrap().1.len(), 16);
    let list = w.get("/api/wwg/speedtests");
    assert!(list.as_array().unwrap().len() == 2 && list[0]["id"] == t2["id"] && list[0].get("samples").is_none());
    assert_eq!(w.get(&format!("/api/wwg/speedtests?peer={a}")).as_array().unwrap().len(), 1);
    w.is("DELETE", &at, Value::Null, 200);
    w.is("GET", &at, Value::Null, 404);
}

/// 诊断资料：设备允许了才能要，交来的只有能发起的人才能下载。
#[test]
fn jobs_collect_and_keep() {
    use wwg_control::bundle::{Hide, PIECE, Piece};
    let (n, w) = Net::new();
    let (_, key) = n.key(&w, json!({}));
    let (a, b) = (n.join(&key, "a"), n.join(&key, "b"));
    let at = format!("/api/peers/{a}/jobs");
    let order = |more: Value| {
        let mut p = json!({"bundle_for": false, "bundle_for_time": 1, "log_file_count": 3, "anonymize": true});
        p.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        json!({"workload": {"type": "bundle", "parameters": p}})
    };
    w.is("POST", &at, order(json!({})), 412);
    let allow = |p: &NodeId| {
        n.sim.allow_jobs(p, true);
        n.api.event(Event::Info { id: *p, info: Info { jobs: true, ..Default::default() } });
        n.settle(|s| s.peers[p].info.jobs);
    };
    allow(&a);
    assert_eq!(w.get(&format!("/api/peers/{a}"))["local_flags"]["remote_jobs_allowed"], true);
    for bad in
        [json!({"bundle_for": true, "bundle_for_time": 6}), json!({"log_file_count": 0}), json!({"anonymize_level": "all"}), json!({"upload_url": "https://x"})]
    {
        w.is("POST", &at, order(bad), 422);
    }
    let j = w.is("POST", &at, order(json!({"anonymize_level": "strict"})), 201);
    assert!(j["status"] == "pending" && j["workload"]["result"]["upload_key"].is_null() && j["workload"]["parameters"]["anonymize_level"] == "strict", "{j}");
    let asked = n.sim.asked(&a);
    assert_eq!((asked[0].id.as_str(), asked[0].minutes, asked[0].lines, asked[0].hide), (id(&j).as_str(), 0, 3000, Hide::All));
    w.is("POST", &at, order(json!({})), 409);
    w.is("DELETE", &format!("/api/wwg/jobs/{}", id(&j)), Value::Null, 409);
    let file = format!("/api/wwg/jobs/{}/bundle", id(&j));
    w.is("GET", &file, Value::Null, 404);
    // 一段段交来。
    let (one, two) = ("a".repeat(PIECE), "end");
    n.sim.piece(&a, Piece { id: id(&j), data: one.clone().into(), ..Default::default() });
    n.sim.piece(&a, Piece { id: id(&j), at: PIECE as u64, data: two.into(), last: true, ..Default::default() });
    let done = |j: &Value, peer: &NodeId| {
        let end = Instant::now() + Duration::from_secs(5);
        loop {
            let j = w.get(&format!("/api/peers/{peer}/jobs/{}", id(j)));
            if j["status"] != "pending" {
                return j;
            }
            assert!(Instant::now() < end);
            std::thread::sleep(Duration::from_millis(5));
        }
    };
    let got = done(&j, &a);
    assert!(got["status"] == "succeeded" && got["workload"]["result"]["upload_key"] == j["id"] && got["completed_at"].is_string(), "{got}");
    let mut all = String::new();
    w.send("GET", &file, "").read_to_string(&mut all).unwrap();
    let (head, body) = all.split_once("\r\n\r\n").unwrap();
    assert!(head.contains("application/zip") && head.contains("attachment; filename=\"wwg-a-20") && body == one + two, "{head}");
    let (auditor, _) = n.user(&w, "auditor");
    assert_eq!(auditor.get(&at).as_array().unwrap().len(), 1);
    auditor.is("GET", &file, Value::Null, 403);
    auditor.is("POST", &at, order(json!({})), 403);
    n.user(&w, "network_admin").0.is("GET", &at, Value::Null, 403);
    // 办不到的，说明原因；别的设备的任务看不到。
    allow(&b);
    let to_b = format!("/api/peers/{b}/jobs");
    let k = w.is("POST", &to_b, order(json!({"bundle_for": true, "bundle_for_time": 5})), 201);
    assert_eq!(n.sim.asked(&b)[0].minutes, 5);
    n.offline(&b);
    let k = done(&k, &b);
    assert_eq!((&k["status"], &k["failed_reason"]), (&json!("failed"), &json!("设备与控制器断开了")));
    w.is("GET", &format!("{at}/{}", id(&k)), Value::Null, 404);
    w.is("POST", &to_b, order(json!({})), 412);
    let seen = w.get("/api/events/audit");
    let count = |code: &str| seen.as_array().unwrap().iter().filter(|e| e["activity_code"] == code).count();
    assert_eq!([count("peer.job.create"), count("wwg.job.download")], [2, 1]);

    // 重新启动时：没有做完的算失败，太久的不留。
    let dir = n.dir.0.join("jobs");
    let edit = |id: &str, k: &str, v: Value| {
        let p = dir.join(format!("{id}.json"));
        let mut j: Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        j[k] = v;
        std::fs::write(p, j.to_string()).unwrap();
    };
    edit(&id(&k), "status", json!("pending"));
    std::fs::write(dir.join("x.part"), "x").unwrap();
    let files = || std::fs::read_dir(&dir).unwrap().count();
    drop(Jobs::open(&n.dir.0).unwrap());
    let again: Value = serde_json::from_slice(&std::fs::read(dir.join(format!("{}.json", id(&k)))).unwrap()).unwrap();
    assert_eq!((&again["error"], files()), (&json!("控制台重新启动了，这次没有收集完"), 3));
    edit(&id(&k), "created", json!("2020-01-01T00:00:00Z"));
    drop(Jobs::open(&n.dir.0).unwrap());
    assert_eq!(files(), 2);
    // 删除，和随设备一起删除。
    w.is("DELETE", &format!("/api/wwg/jobs/{}", id(&j)), Value::Null, 200);
    assert_eq!((files(), w.get(&at)), (0, json!([])));
    w.is("POST", &at, order(json!({})), 201);
    w.is("DELETE", &format!("/api/peers/{a}"), Value::Null, 200);
    n.settle(|_| files() == 0);
}

/// 一个假的身份服务，按规范核对控制台发来的请求。`person` 是它说的登录者。
struct Provider {
    issuer: String,
    person: Arc<Mutex<Value>>,
    /// 用户信息接口多给的内容。
    more: Arc<Mutex<Value>>,
}
impl Provider {
    fn new(post: bool) -> Provider {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let issuer = format!("http://{}/realm", l.local_addr().unwrap());
        let p = Provider { issuer: issuer.clone(), person: Arc::new(Mutex::new(json!({}))), more: Arc::default() };
        let (person, more, iss) = (p.person.clone(), p.more.clone(), issuer);
        let b64 = |v: &Value| crate::oidc::base64url(v.to_string().as_bytes());
        let answer = move |r: Request| match r.path.join("/").as_str() {
            "realm/.well-known/openid-configuration" => {
                let how = if post { "client_secret_post" } else { "client_secret_basic" };
                let at = |x: &str| format!("{iss}/{x}");
                Response::json(
                    200,
                    &json!({"issuer": iss, "authorization_endpoint": at("auth?x=1"), "token_endpoint": at("token"),
                    "userinfo_endpoint": at("me"), "token_endpoint_auth_methods_supported": [how]}),
                )
            }
            "realm/token" => {
                let sent = String::from_utf8(r.body.clone()).unwrap();
                let arg = |k: &str| sent.split('&').find_map(|x| x.strip_prefix(&format!("{k}=")).map(String::from)).unwrap_or_default();
                // 授权码里写着登录时给的两个值，免得另外记。
                let code = arg("code");
                let (challenge, nonce) = code.split_once('.').unwrap();
                assert_eq!(crate::oidc::challenge(&arg("code_verifier")), challenge);
                assert!(arg("grant_type") == "authorization_code" && arg("redirect_uri").contains("%2Fapi%2Fwwg%2Flogin%2Fcallback"));
                if post {
                    assert!(arg("client_id") == "console" && arg("client_secret") == "s%20%3A");
                } else {
                    assert_eq!(r.header("authorization"), Some("Basic Y29uc29sZTpzJTIwJTNB")); // console:s%20%3A
                }
                let mut c = json!({"iss": iss, "aud": "console", "exp": Time::now().0 / 1000 + 60, "nonce": nonce});
                c.as_object_mut().unwrap().extend(lock(&person).as_object().unwrap().clone());
                Response::json(200, &json!({"access_token": "at", "id_token": format!("{}.{}.x", b64(&json!({})), b64(&c))}))
            }
            "realm/me" => {
                assert_eq!(r.header("authorization"), Some("Bearer at"));
                Response::json(200, &*lock(&more))
            }
            x => Response::from(Fail::missing(x)),
        };
        std::thread::spawn(move || http::serve(l, None, Arc::new(answer)));
        p
    }
    fn body(&self) -> Value {
        json!({"type": "oidc", "name": "公司账号", "issuer": self.issuer, "client_id": "console", "client_secret": "s :"})
    }
    /// 在新的浏览器里登录，返回这个浏览器和最后跳去的地方。
    fn login(&self, n: &Net, id: &str, person: Value) -> (Web, String) {
        *lock(&self.person) = person;
        let mut w = n.web();
        let a = w.call("GET", &format!("/api/wwg/login/oidc/{id}"), Value::Null);
        let to = place(&a);
        let arg = |k: &str| to.split(['?', '&']).find_map(|x| x.strip_prefix(&format!("{k}="))).unwrap().to_string();
        assert!(to.starts_with(&format!("{}/auth?x=1&", self.issuer)) && arg("response_type") == "code" && arg("code_challenge_method") == "S256");
        assert_eq!(arg("redirect_uri"), "http%3A%2F%2Flocalhost%2Fapi%2Fwwg%2Flogin%2Fcallback");
        let line = a.head.lines().find_map(|l| l.strip_prefix("Set-Cookie: ")).unwrap();
        assert!(line.contains("HttpOnly") && line.contains("SameSite=Lax") && line.contains(&arg("state")));
        w.cookie = line.split(';').next().unwrap().into();
        let back = format!("/api/wwg/login/callback?state={}&code={}.{}", arg("state"), arg("code_challenge"), arg("nonce"));
        // 别的浏览器拿着同一个网址也没有用。
        assert!(place(&n.web().call("GET", &back, Value::Null)).starts_with("/#sso_error="));
        let a = w.call("GET", &back, Value::Null);
        let to = place(&a);
        if to == "/" {
            assert!(place(&w.call("GET", &back, Value::Null)).starts_with("/#sso_error=")); // 只能用一次
            w.keep(&a);
        }
        (w, to)
    }
}
fn place(a: &Answer) -> String {
    assert_eq!(a.code, 302, "{}", a.body);
    a.head.lines().find_map(|l| l.strip_prefix("Location: ")).unwrap().into()
}

#[test]
fn single_sign_on() {
    let ((n, w), p) = (Net::new(), Provider::new(false));
    assert_eq!(w.get("/api/wwg/login/providers"), json!([]));
    let at = "/api/identity-providers";
    // 填错了马上知道。
    for (k, v) in [("issuer", format!("{}x", p.issuer)), ("issuer", "http://id.example.com".into()), ("client_secret", " ".into()), ("name", "".into())] {
        let mut bad = p.body();
        bad[k] = v.into();
        w.is("POST", at, bad, 422);
    }
    let made = w.is("POST", at, p.body(), 200);
    assert!(made.get("client_secret").is_none());
    let idp = id(&made);
    assert_eq!(n.web().get("/api/wwg/login/providers"), json!([{"id": idp, "type": "oidc", "name": "公司账号"}]));
    let one = format!("{at}/{idp}");
    // 不写密钥时保留原来的，下面还要用它登录。
    assert_eq!(w.is("PUT", &one, json!({"type": "zitadel", "name": "新名字"}), 200)["type"], "zitadel");
    w.is("PUT", &one, json!({"type": "google"}), 422); // 第三方的账号都不接

    // 与所有者同邮箱的人是另一个用户，而且要先批准。
    let who = json!({"sub": "7", "email": "Root@example.com", "name": "冒名者"});
    let refused = |to: String, why: &str| assert!(to.contains(&crate::util::percent(why)), "{to}");
    let (_, to) = p.login(&n, &idp, who.clone());
    refused(to, "批准");
    let list = w.get("/api/users");
    let new = list.as_array().unwrap().iter().find(|u| u["name"] == "冒名者").unwrap();
    assert!(new["role"] == "user" && new["pending_approval"] == true && new["is_blocked"] == true && new["idp_id"] == idp.as_str());
    let uid = id(new);
    refused(p.login(&n, &idp, who.clone()).1, "批准");
    assert_eq!(w.get("/api/users").as_array().unwrap().len(), 2);
    assert_eq!(w.is("POST", &format!("/api/users/{uid}/approve"), Value::Null, 200)["pending_approval"], false);
    w.is("POST", &format!("/api/users/{uid}/approve"), Value::Null, 412);
    w.is("DELETE", &format!("/api/users/{uid}/reject"), Value::Null, 412);
    let (u, to) = p.login(&n, &idp, who.clone());
    assert_eq!(to, "/");
    let me = u.get("/api/users/current");
    assert!(me["id"] == uid.as_str() && me["role"] == "user" && me["email"] == "root@example.com");
    // 密码登录仍然只认本地账号；账号要求两步验证时，也不管用身份服务登录的人。
    let mut local = n.web();
    assert_eq!(local.login("root@example.com", PASS)["role"], "owner");
    u.is("PUT", &format!("/api/users/{uid}/password"), json!({"old_password": "x", "new_password": PASS}), 412);
    let set = |v: Value| {
        n.api
            .change(&Who::default(), |s, _| {
                let mut all = serde_json::to_value(&s.settings).unwrap();
                all.as_object_mut().unwrap().extend(v.as_object().unwrap().clone());
                s.settings = typed(all)?;
                Ok(())
            })
            .unwrap()
    };
    set(json!({"local_mfa_enabled": true}));
    u.get("/api/peers");
    set(json!({"local_mfa_enabled": false}));

    // 有人用它登录过，就不能改签发地址。
    let other = Provider::new(true);
    w.is("PUT", &one, json!({"issuer": other.issuer}), 412);
    // 另一个身份服务里同编号的人不是同一个人。拒绝之后就没有这个用户了。
    let second = id(&w.is("POST", at, other.body(), 200));
    refused(other.login(&n, &second, who.clone()).1, "批准");
    let find = |w: &Web, i: &str| w.get("/api/users").as_array().unwrap().iter().find(|u| u["idp_id"] == i).cloned();
    w.is("DELETE", &format!("/api/users/{}/reject", id(&find(&w, &second).unwrap())), Value::Null, 200);
    assert!(find(&w, &second).is_none());

    // 停用、删掉身份服务，登录随即作废。
    w.is("PUT", &format!("/api/users/{uid}"), json!({"role": "user", "auto_groups": [], "is_blocked": true}), 200);
    u.is("GET", "/api/users/current", Value::Null, 401);
    refused(p.login(&n, &idp, who.clone()).1, "停用");
    w.is("PUT", &format!("/api/users/{uid}"), json!({"role": "user", "auto_groups": [], "is_blocked": false}), 200);
    let (u, _) = p.login(&n, &idp, who);
    w.is("DELETE", &one, Value::Null, 200);
    u.is("GET", "/api/users/current", Value::Null, 401);
    assert!(place(&n.web().call("GET", &format!("/api/wwg/login/oidc/{idp}"), Value::Null)).starts_with("/#sso_error="));
}

/// 从身份服务同步用户组：设备跟着进出，管理员另外给的组不动。
#[test]
fn groups_from_the_provider() {
    let ((n, w), p) = (Net::new(), Provider::new(true));
    let idp = id(&w.is("POST", "/api/identity-providers", p.body(), 200));
    let account = w.get("/api/accounts")[0].clone();
    let set = |v: Value| {
        let mut s = account["settings"].clone();
        s.as_object_mut().unwrap().extend(v.as_object().unwrap().clone());
        w.is("PUT", &format!("/api/accounts/{}", id(&account)), json!({"settings": s}), 200);
    };
    set(json!({"jwt_groups_enabled": true, "jwt_groups_claim_name": "roles", "extra": {"user_approval_required": false}}));
    let (kept, dev) = (w.group("kept", &[]), w.group("dev", &[]));
    let names = |uid: &str| -> Vec<String> {
        let st = n.api.store.get().unwrap();
        let mut v: Vec<String> = st.users[uid].auto_groups.iter().map(|g| st.groups[g].name.clone()).collect();
        v.sort();
        v
    };
    let (u, to) = p.login(&n, &idp, json!({"sub": "a", "email": "a@example.com", "name": "甲", "roles": ["dev", "All", " ops "]}));
    assert_eq!(to, "/");
    let uid = id(&u.get("/api/users/current"));
    assert_eq!(names(&uid), ["dev", "ops"]);
    let all = w.get("/api/groups");
    let of = |name: &str| all.as_array().unwrap().iter().find(|g| g["name"] == name).unwrap()["issued"].clone();
    assert_eq!((of("dev"), of("ops")), (json!("api"), json!("jwt")));

    let key = u.is("POST", "/api/wwg/enroll", Value::Null, 200)["key"].as_str().unwrap().to_string();
    let peer = n.join(&key, "laptop");
    let mut groups = u.get("/api/users/current")["auto_groups"].as_array().unwrap().clone();
    groups.push(json!(kept));
    w.is("PUT", &format!("/api/users/{uid}"), json!({"role": "user", "auto_groups": groups, "is_blocked": false}), 200);
    // 令牌里没有的，从用户信息接口取；编号对不上的不要。
    *lock(&p.more) = json!({"sub": "a", "email": "a@example.com", "name": "甲", "roles": "ops"});
    assert_eq!(p.login(&n, &idp, json!({"sub": "a"})).1, "/");
    assert_eq!(names(&uid), ["kept", "ops"]);
    let st = n.api.store.get().unwrap();
    assert!(!st.groups[&dev].peers.contains(&peer) && st.groups[&kept].peers.contains(&peer));
    *lock(&p.more) = json!({"sub": "b", "roles": ["dev"]});
    assert_eq!(p.login(&n, &idp, json!({"sub": "a"})).1, "/");
    assert_eq!(names(&uid), ["kept"]);

    // 不在允许的组里就进不来。
    set(json!({"jwt_groups_enabled": true, "jwt_groups_claim_name": "roles", "jwt_allow_groups": ["ops"], "extra": {"user_approval_required": false}}));
    assert!(p.login(&n, &idp, json!({"sub": "c", "roles": ["dev"]})).1.starts_with("/#sso_error="));
    assert_eq!(p.login(&n, &idp, json!({"sub": "c", "roles": ["ops"]})).1, "/");
}

/// 接收方：每个请求照 `code` 答，把路径、头和内容交出来。连接一直留着。
struct Sink {
    url: String,
    code: Arc<std::sync::atomic::AtomicU16>,
    got: Receiver<(String, Value)>,
    /// 一共来过几条连接。
    conns: Arc<std::sync::atomic::AtomicU16>,
}
impl Sink {
    fn new() -> Sink {
        use std::sync::atomic::AtomicU16;
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        let ((tx, got), code, conns) = (channel(), Arc::new(AtomicU16::new(200)), Arc::new(AtomicU16::new(0)));
        let (answer, count) = (code.clone(), conns.clone());
        std::thread::spawn(move || {
            for s in l.incoming() {
                count.fetch_add(1, SeqCst);
                let (tx, answer, s) = (tx.clone(), answer.clone(), s.unwrap());
                std::thread::spawn(move || {
                    let mut r = BufReader::new(s);
                    loop {
                        let (mut head, mut n) = (String::new(), 0);
                        while !head.ends_with("\r\n\r\n") {
                            let from = head.len();
                            if r.read_line(&mut head).unwrap_or(0) == 0 {
                                return;
                            }
                            n = head[from..].strip_prefix("Content-Length: ").map_or(n, |n| n.trim().parse().unwrap());
                        }
                        let mut b = vec![0; n];
                        r.read_exact(&mut b).unwrap();
                        write!(r.get_mut(), "HTTP/1.1 {} X\r\nContent-Length: 2\r\n\r\nok", answer.load(SeqCst)).unwrap();
                        let _ = tx.send((head, serde_json::from_slice(&b).unwrap_or(Value::Null)));
                    }
                });
            }
        });
        Sink { url, code, got, conns }
    }
    fn next(&self) -> (String, Value) {
        self.got.recv_timeout(Duration::from_secs(5)).expect("等不到事件")
    }
    /// 直到收到这种事件，返回途中经过的。
    fn until(&self, code: &str) -> Vec<Value> {
        let mut all = vec![];
        while all.last().is_none_or(|v: &Value| v["code"] != code) {
            all.push(self.next().1);
        }
        all
    }
    fn quiet(&self) {
        assert!(self.got.recv_timeout(Duration::from_millis(400)).is_err());
    }
}
use std::sync::atomic::Ordering::SeqCst;

/// 通知：只发选了的事件；对方暂时不通时留着重试，重启也不丢；对方不收的内容不挡住后面的。
#[test]
fn notifications() {
    let (n, w) = Net::new();
    let (at, sink) = ("/api/integrations/notifications/channels", Sink::new());
    assert_eq!(w.get("/api/integrations/notifications/types")["wwg.peer.pending"], "设备等待批准");
    let hook = |events: Value, more: Value| {
        let mut v =
            json!({"type": "webhook", "target": {"url": format!("{}/hook", sink.url), "headers": {"X-Key": "秘密"}}, "event_types": events, "enabled": true});
        v.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        v
    };
    let wanted = || json!(["group.add", "wwg.peer.pending", "group.add"]);
    for bad in [
        hook(json!([]), json!({})),
        hook(json!(["nope"]), json!({})),
        hook(wanted(), json!({"target": {"url": "ftp://x"}})),
        hook(wanted(), json!({"target": {"url": "http://x", "headers": {"A": "****"}}})),
        hook(wanted(), json!({"target": {"url": "http://x", "headers": {"A": "b\r\nc"}}})),
        hook(wanted(), json!({"type": "email", "target": {"emails": ["x>"]}})),
        hook(wanted(), json!({"type": "email"})),
        hook(wanted(), json!({"type": "slack"})),
    ] {
        w.is("POST", at, bad, 422);
    }
    let c = w.is("POST", at, hook(wanted(), json!({})), 200);
    assert!(c["target"]["headers"]["X-Key"] == "****" && c["event_types"] == json!(["group.add", "wwg.peer.pending"]) && c.get("last_error").is_none(), "{c}");
    let one = format!("{at}/{}", id(&c));
    let group = |name: &str| w.is("POST", "/api/groups", json!({"name": name}), 200);
    group("甲");
    let (head, v) = sink.next();
    assert!(head.starts_with("POST /hook HTTP/1.1\r\n") && head.contains("X-Key: 秘密\r\n") && head.contains("Content-Type: application/json"), "{head}");
    assert!(v["message"] == "新建组：甲" && v["code"] == "group.add" && v["initiator_id"].is_string() && v["meta"].get("initiator_email").is_none(), "{v}");
    sink.quiet();

    // 设备要批准时，写上设备的名称
    let (_, early) = n.key(&w, json!({}));
    let account = w.get("/api/accounts")[0].clone();
    let mut set = account["settings"].clone();
    (set["extra"]["peer_approval_enabled"], set["extra"]["user_email_mapping_enabled"]) = (true.into(), true.into());
    w.is("PUT", &format!("/api/accounts/{}", id(&account)), json!({"settings": set}), 200);
    let (_, key) = n.key(&w, json!({}));
    n.sim.join(&key, "laptop", "linux").unwrap();
    assert_eq!(sink.next().1["message"], "设备等待批准：laptop");
    // 打开审批之前建的密钥，设备先成为成员再扣下，也要说
    n.join(&early, "desktop");
    assert_eq!(sink.next().1["message"], "设备等待批准：desktop");

    // 对方出错：留着重试，界面上看得到原因；恢复以后一条不少、次序不乱
    sink.code.store(503, SeqCst);
    group("乙");
    assert_eq!(sink.next().1["message"], "新建组：乙");
    let end = Instant::now() + Duration::from_secs(5);
    while w.get(&one)["last_error"] != "对方答了 503。" {
        assert!(Instant::now() < end, "{}", w.get(&one));
        std::thread::sleep(Duration::from_millis(5));
    }
    group("丙");
    sink.code.store(200, SeqCst);
    let mut got = vec![sink.next().1];
    while got.last().unwrap()["message"] != "新建组：丙" {
        got.push(sink.next().1);
    }
    assert!(
        got.iter().all(|v| v["message"] == "新建组：乙" || v["message"] == "新建组：丙") && got[0]["meta"]["initiator_email"] == "root@example.com",
        "{got:?}"
    );
    // 这样的内容对方不收：丢掉，不挡住后面的
    sink.code.store(422, SeqCst);
    group("丁");
    sink.next();
    std::thread::sleep(Duration::from_millis(50));
    sink.code.store(200, SeqCst);
    group("戊");
    assert_eq!(sink.next().1["message"], "新建组：戊");
    assert!(w.get(&one).get("last_error").is_none());

    // 停用期间的不补发；换了地方要重新填请求头；方式不能改
    w.is("PUT", &one, json!({"enabled": false}), 200);
    group("己");
    sink.quiet();
    w.is("PUT", &one, json!({"enabled": true, "target": {"url": format!("{}/other", sink.url), "headers": {"X-Key": "****"}}}), 200);
    group("庚");
    let (head, v) = sink.next();
    assert!(head.starts_with("POST /other") && head.contains("X-Key: 秘密") && v["message"] == "新建组：庚", "{v}");
    w.is("PUT", &one, json!({"target": {"url": "https://evil.example/", "headers": {"X-Key": "****"}}}), 422);
    w.is("PUT", &one, json!({"type": "email", "target": {"emails": ["a@b"]}}), 422);
    let (m, _) = n.user(&w, "network_admin");
    m.is("GET", at, Value::Null, 403);
    w.is("DELETE", &one, Value::Null, 200);
    group("辛");
    sink.quiet();
    w.is("GET", &one, Value::Null, 404);
}

#[test]
fn mail_notifications() {
    let (_n, w) = Net::new();
    let m = w.get("/api/wwg/mail");
    assert_eq!(m, json!({"host": "", "port": 465, "security": "tls", "username": "", "from": "", "password_set": false}));
    w.is("POST", "/api/wwg/mail/test", json!({"to": "a@example.com"}), 412);
    let (f, said) = crate::mail::tests::fake("250 AUTH PLAIN\r\n", "RCPT TO:<BAD");
    let set = |more: Value| {
        let mut v = json!({"host": f.host, "port": f.port, "security": "none", "username": "", "from": f.from});
        v.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        v
    };
    for bad in [
        json!({"host": "a b"}),
        json!({"port": 0}),
        json!({"from": "x"}),
        json!({"security": "ssl"}),
        json!({"host": "mail.example", "username": "u", "password": "p"}),
    ] {
        w.is("PUT", "/api/wwg/mail", set(bad), 422);
    }
    let v = w.is("PUT", "/api/wwg/mail", set(json!({"username": "u", "password": "p"})), 200);
    assert!(v["password_set"] == true && v.get("password").is_none(), "{v}");
    assert!(w.is("PUT", "/api/wwg/mail", set(json!({"username": "u"})), 200)["password_set"] == true, "没有写密码就是不改");
    w.is("PUT", "/api/wwg/mail", set(json!({"username": "u", "host": "evil.example", "security": "tls"})), 422);
    w.is("POST", "/api/wwg/mail/test", json!({"to": "a@example.com"}), 200);
    assert!(said.recv().unwrap().contains(&"RCPT TO:<a@example.com>".to_string()));
    let e = w.is("POST", "/api/wwg/mail/test", json!({"to": "bad@example.com"}), 422);
    assert!(e["message"].as_str().unwrap().contains("不接受收件人 bad@example.com"), "{e}");
    said.recv().unwrap();

    // 接连发生的几件事合成一封，写明是谁做的
    let c = json!({"type": "email", "target": {"emails": ["a@example.com"]}, "event_types": ["group.add", "group.delete"], "enabled": true});
    w.is("POST", "/api/integrations/notifications/channels", c, 200);
    let g = w.is("POST", "/api/groups", json!({"name": "甲"}), 200);
    w.is("DELETE", &format!("/api/groups/{}", id(&g)), Value::Null, 200);
    let l = said.recv_timeout(Duration::from_secs(5)).unwrap();
    let body: String = l.iter().skip_while(|l| !l.is_empty()).take_while(|l| *l != ".").cloned().collect();
    let body = String::from_utf8(crate::oidc::unbase64(&body).unwrap()).unwrap();
    assert!(body.contains("新建组：甲\r\n    操作人：站长（root@example.com）") && body.contains("删除组：甲"), "{body}");
}

/// 事件外发：保存之前先试发；重启以后接着送；流量记录也发。
#[test]
fn event_streams() {
    let (n, w) = Net::new();
    let (at, sink) = ("/api/event-streaming", Sink::new());
    let http = |more: Value| {
        let mut c = json!({"url": sink.url, "headers": "Authorization: Bearer x"});
        c.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        json!({"platform": "generic_http", "config": c, "enabled": true})
    };
    sink.code.store(403, SeqCst);
    assert_eq!(w.is("POST", at, http(json!({})), 422)["message"], "测试事件没有送到：对方答了 403。");
    assert_eq!(w.get(at), json!([]));
    w.is("POST", at, http(json!({"body_template": "{{.Nope}}"})), 422);
    w.is("POST", at, json!({"platform": "datadog", "config": {"site": "a", "api_key": "b"}, "enabled": true}), 422);
    sink.code.store(200, SeqCst);
    let s = w.is("POST", at, http(json!({})), 200);
    assert!(s["id"] == 1 && s["config"]["headers"] == "Authorization: ****" && s["created_at"].is_string(), "{s}");
    let got = sink.until("integration.create");
    assert!(got.iter().filter(|v| v["code"] == "wwg.test").count() == 2 && got.len() == 3, "{got:?}");
    // 改模板；请求头照旧
    let one = format!("{at}/1");
    let v = w.is("PUT", &one, http(json!({"headers": "Authorization: ****", "body_template": "{\"code\": \"{{.Code}}\", \"text\": \"{{.Message}}\"}"})), 200);
    assert_eq!(v["config"]["headers"], "Authorization: ****");
    let (head, v) = sink.next();
    assert!(head.contains("Authorization: Bearer x") && v["text"].is_string() && v.get("id").is_none(), "{head}{v}");
    sink.until("integration.update");
    let conns = sink.conns.load(SeqCst);
    for i in 0..20 {
        w.is("POST", "/api/groups", json!({"name": format!("g{i}")}), 200);
    }
    let texts: Vec<Value> = (0..20).map(|_| sink.next().1["text"].take()).collect();
    assert!(texts.iter().enumerate().all(|(i, t)| *t == format!("新建组：g{i}")), "{texts:?}");
    assert!(sink.conns.load(SeqCst) - conns < 10, "一批用一条连接");

    // 没有写的可选项，在给了整份设置时就是不要了；只给一项时别的不动
    assert!(w.is("PUT", &one, json!({"config": {"url": sink.url}}), 200)["config"].get("body_template").is_none());
    sink.until("integration.update");
    let v = w.is("PUT", &one, json!({"config": {"headers": "X: 1"}}), 200);
    assert!(v["config"]["url"] == json!(sink.url) && v["config"]["headers"] == "X: ****");
    sink.until("integration.update");

    // 流量记录
    let set = json!({"network_traffic_logs_enabled": true, "network_traffic_logs_groups": [], "network_traffic_packet_counter_enabled": true});
    let account = w.get("/api/accounts")[0].clone();
    let mut settings = account["settings"].clone();
    settings["extra"].as_object_mut().unwrap().extend(set.as_object().unwrap().clone());
    w.is("PUT", &format!("/api/accounts/{}", id(&account)), json!({"settings": settings}), 200);
    let (_, key) = n.key(&w, json!({}));
    let (a, b) = (n.join(&key, "a"), n.join(&key, "b"));
    sink.until("peer.setupkey.add");
    sink.until("peer.setupkey.add");
    let ips: Vec<IpAddr> = [&a, &b].iter().map(|i| w.get(&format!("/api/peers/{i}"))["ip"].as_str().unwrap().parse().unwrap()).collect();
    let now = Time::now().0 as u64;
    let f = Flow {
        id: 7,
        peer: b,
        from: (ips[0], 5000),
        to: (ips[1], 443),
        proto: 6,
        ours: true,
        since: now,
        until: now,
        start: true,
        tx: (1, 60),
        end: false,
        drops: 0,
        rx: (0, 0),
        name: String::new(),
    };
    n.api.event(Event::Flows { id: a, flows: vec![f], lost: 0 });
    let f = sink.until("wwg.traffic").pop().unwrap();
    assert!(f["message"].as_str().unwrap().starts_with("流量：a（") && f["meta"]["tx_bytes"] == 60 && f["initiator_id"] == a.to_string(), "{f}");

    // 控制台重启期间记下的，起来以后接着送，不重复
    sink.code.store(500, SeqCst);
    w.is("POST", "/api/groups", json!({"name": "停机前"}), 200);
    sink.next();
    let (api, at2) = Net::start(&n.sim, &n.dir);
    sink.code.store(200, SeqCst);
    let mut w2 = n.web();
    w2.at = at2;
    w2.login("root@example.com", PASS);
    let all = sink.until("dashboard.login");
    assert!(all.iter().any(|v| v["message"] == "新建组：停机前"), "{all:?}");
    drop(api);
    w.is("DELETE", &one, Value::Null, 200);
    assert_eq!(w.get(at), json!([]));
}
