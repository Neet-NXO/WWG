//! 建立管理员、登录、两步验证、用户、邀请、访问令牌、账号设置。

use super::*;
use crate::auth::{check_password, hash_password, initial_password, long_enough, strong};
use crate::util::new_id;
use serde::Deserialize;
use std::collections::BTreeMap;
use wwg_base::Prefix;

/// 登录一次管 7 天。
pub(super) const SESSION: i64 = 7 * 86400;
const DAY: i64 = 86400;

fn email(s: &str) -> Result<String> {
    let s = s.trim().to_lowercase();
    let good = s.split_once('@').is_some_and(|(a, b)| !a.is_empty() && !b.is_empty() && !b.contains('@'));
    if !good || s.len() > 254 || s.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(Fail::invalid("邮箱的格式不对。"));
    }
    Ok(s)
}
fn free(st: &State, mail: &str) -> Result<()> {
    if st.users.values().any(|u| u.local() && u.email == mail) || st.invites.values().any(|i| i.email == mail && i.expires_at > Time::now()) {
        return Err(Fail::conflict(format!("{mail} 已经是用户，或已经收到邀请。")));
    }
    Ok(())
}
/// 已经做好的可选功能，名字见 web/API.md。只存下设置、还没有传给设备的不算。
const FEATURES: [&str; 7] = ["identity_providers", "geo_check", "certificate_check", "notifications", "event_streaming", "network_traffic", "remote_jobs"];
/// 应答和审计里给出权限，网页据此决定显示什么。
fn permissions(st: &State, role: Role) -> Value {
    let ops = [("read", Op::Read), ("create", Op::Create), ("update", Op::Update), ("delete", Op::Delete)];
    let modules: BTreeMap<&str, BTreeMap<&str, bool>> = MODULES.iter().map(|m| (*m, ops.iter().map(|(k, o)| (*k, role.may(m, *o))).collect())).collect();
    let blocked = role.restricted() && st.settings.regular_users_view_blocked;
    json!({"is_restricted": role.restricted(), "modules": modules, "view_blocked": blocked, "features": FEATURES})
}
pub(super) fn user_json(id: &str, u: &User, me: &str) -> Value {
    let mut v = json!({
        "id": id, "email": u.email, "name": u.name, "role": u.role, "auto_groups": u.auto_groups,
        "status": if u.blocked { "blocked" } else { "active" },
        "is_current": id == me, "is_service_user": u.service, "is_blocked": u.blocked, "pending_approval": u.pending, "issued": "api",
    });
    if let Some((idp, _)) = &u.idp {
        v["idp_id"] = json!(idp);
    }
    if !u.last_login.is_never() {
        v["last_login"] = json!(u.last_login);
    }
    v
}

/// 重新生成网络所需的初始状态：All 组和全通的默认策略，与还没有控制台时一样。
fn first_state(owner: &str) -> State {
    let (all, policy) = (new_id(), new_id());
    let rule = Rule {
        id: new_id(),
        name: "Default".into(),
        description: "成员之间全部放行".into(),
        enabled: true,
        action: Action::Accept,
        bidirectional: true,
        protocol: Protocol::All,
        ports: vec![],
        port_ranges: vec![],
        sources: vec![all.clone()],
        source: None,
        destinations: vec![all.clone()],
        destination: None,
    };
    let default =
        Policy { name: "Default".into(), description: "成员之间全部放行".into(), enabled: true, source_posture_checks: vec![], rules: vec![rule] };
    State {
        id: new_id(),
        created_at: Time::now(),
        created_by: owner.into(),
        settings: Settings { ipv6_enabled_groups: vec![all.clone()], ..Default::default() },
        users: BTreeMap::new(),
        idps: Default::default(),
        invites: BTreeMap::new(),
        tokens: BTreeMap::new(),
        sessions: BTreeMap::new(),
        peers: BTreeMap::new(),
        setup_keys: BTreeMap::new(),
        groups: [(all, Group { name: ALL.into(), ..Default::default() })].into(),
        policies: [(policy, default)].into(),
        posture_checks: BTreeMap::new(),
        routes: BTreeMap::new(),
        networks: BTreeMap::new(),
        exit_nodes: BTreeMap::new(),
        exit_routes: BTreeMap::new(),
        nameservers: BTreeMap::new(),
        zones: BTreeMap::new(),
        dns: DnsSettings::default(),
        last_rotated: Time::NEVER,
        mail: Default::default(),
        channels: Default::default(),
        streams: Default::default(),
        last_stream: 0,
    }
}

impl Api {
    pub(super) fn setup(&self, req: &Request) -> Result<Response> {
        #[derive(Deserialize)]
        struct Setup {
            email: String,
            password: String,
            #[serde(default)]
            name: String,
            #[serde(default)]
            setup_code: String,
        }
        if self.store.get().is_some() {
            return Err(Fail::precondition("已经建立过管理员了，请直接登录。"));
        }
        let s: Setup = body(req, true)?;
        let now = Time::now();
        self.guard.check(req.ip(), "setup", now)?;
        if !same(s.setup_code.trim().as_bytes(), self.setup_code.as_bytes()) {
            self.guard.failed(req.ip(), "setup", now);
            return Err(Fail::denied("建立码不对。请在服务器上运行 wwg-ctl web 查看。"));
        }
        let mail = email(&s.email)?;
        long_enough(&s.password)?;
        let shown = if s.name.trim().is_empty() { mail.clone() } else { name(&s.name, 100)? };
        let id = new_id();
        let mut st = first_state(&id);
        let user = User { password: Some(hash_password(&s.password)), ..User::new(mail.clone(), shown.clone(), Role::Owner) };
        st.users.insert(id.clone(), user);
        let members = self.members()?;
        for m in &members {
            st.peers.insert(m.member.id, Peer { created_at: Time(m.joined as i64 * 1000), ..Default::default() });
        }
        if let Reply::Settings { settings } = self.command(Command::Settings)? {
            super::import::import(&mut st, &members, &settings);
        }
        let who = Who { id: id.clone(), name: shown, email: mail.clone() };
        let mut log = Log::default();
        log.add("account.create", &st.id, &[]);
        self.store.init(st, &who, log)?;
        self.backend.refresh();
        Ok(Response::json(200, &json!({"user_id": id, "email": mail})))
    }

    /// 忘了密码时，由能登录服务器的人在命令行重设。返回新密码；两步验证一并关闭，已有的登录作废。
    pub fn reset_password(&self, mail: &str) -> std::result::Result<String, String> {
        let (mail, new) = (mail.trim().to_lowercase(), initial_password());
        let hash = hash_password(&new);
        let who = Who { name: "服务器命令行".into(), ..Default::default() };
        let done = self.store.change(&who, |s, log| {
            let found = s.users.iter_mut().find(|u| u.1.email == mail && u.1.local());
            let (id, u) = found.ok_or_else(|| Fail::new(404, format!("没有邮箱是 {mail} 的用户。")))?;
            (u.password, u.totp) = (Some(hash), None);
            s.sessions.retain(|_, x| x.user != *id);
            log.add("wwg.user.password.reset", id, &[("email", &mail)]);
            Ok(())
        });
        done.map(|_| new).map_err(|f| f.message)
    }

    pub(super) fn login(&self, req: &Request) -> Result<Response> {
        #[derive(Deserialize)]
        struct Login {
            email: String,
            password: String,
            #[serde(default)]
            code: String,
        }
        let l: Login = body(req, true)?;
        let (mail, now, ip) = (l.email.trim().to_lowercase(), Time::now(), req.ip());
        let mail: String = mail.chars().filter(|c| !c.is_control()).take(254).collect();
        self.guard.check(ip, &mail, now)?;
        let st = self.store.get().ok_or_else(|| Fail::precondition("还没有建立管理员。"))?;
        let found = st.users.iter().find(|u| u.1.email == mail && u.1.local());
        let from = ip.map(|a| a.to_string()).unwrap_or_default();
        let fail = |totp: bool, m: &str| {
            self.guard.failed(ip, &mail, now);
            let mut log = Log::default();
            log.add("wwg.login.fail", found.map_or("", |u| u.0), &[("email", &mail), ("ip", &from)]);
            self.store.log(&Who::default(), log);
            Fail { totp_required: totp, ..Fail::unauthorized(m) }
        };
        if !check_password(&l.password, found.and_then(|u| u.1.password.as_deref())) {
            return Err(fail(false, "邮箱或密码不对。"));
        }
        let (id, u) = found.expect("密码对了就一定有这个用户");
        if u.blocked {
            return Err(Fail::denied("这个账号已被停用，请联系管理员。"));
        }
        let token = secret(43);
        let who = Who { id: id.clone(), name: u.name.clone(), email: u.email.clone() };
        if u.totp_on() && l.code.trim().is_empty() {
            return Err(Fail { totp_required: true, ..Fail::unauthorized("请输入两步验证码。") });
        }
        let done = self.store.change(&who, |s, log| {
            s.sessions.retain(|_, x| x.expires > now);
            let u = s.users.get_mut(id).filter(|u| !u.blocked).ok_or_else(|| Fail::unauthorized("邮箱或密码不对。"))?;
            // 在改动里核对，同一个验证码同时用两次也只有一次成功。
            if let Some(t) = u.totp.as_mut().filter(|t| t.on)
                && !t.accept(&l.code, now)
            {
                return Ok(false);
            }
            u.last_login = now;
            s.sessions.insert(digest(&token), Session { user: id.clone(), created_at: now, expires: now.plus_secs(SESSION) });
            log.add("dashboard.login", id, &[("ip", &from)]);
            Ok(true)
        })?;
        if !done {
            return Err(fail(true, "两步验证码不对，或已经用过。"));
        }
        self.guard.passed(ip, &mail);
        let st = self.store.get().expect("刚刚还在");
        let mut v = user_json(id, &st.users[id], id);
        v["permissions"] = permissions(&st, u.role);
        Ok(Response::json(200, &v).with("Set-Cookie", self.cookie(req, &token, SESSION)))
    }
    pub(super) fn cookie(&self, req: &Request, token: &str, age: i64) -> String {
        let secure = if req.tls || self.opts.proxied { "; Secure" } else { "" };
        format!("{COOKIE}={token}; Path=/; Max-Age={age}; HttpOnly; SameSite=Strict{secure}")
    }
    pub(super) fn logout(&self, req: &Request) -> Result<Response> {
        if let Some(h) = req.cookie(COOKIE).map(digest)
            && self.store.get().is_some_and(|s| s.sessions.contains_key(&h))
        {
            if req.header("x-wwg") != Some("1") {
                return Err(Fail::denied("请求缺少 X-WWG 头，可能不是从控制台发出的。"));
            }
            self.store.change(&Who::default(), |s, _| Ok(s.sessions.remove(&h)))?;
        }
        Ok(Response::empty(204).with("Set-Cookie", self.cookie(req, "", 0)))
    }

    fn invite(&self, token: &str) -> Result<(Arc<State>, String)> {
        let (st, h) = (self.store.get().ok_or_else(|| Fail::missing("这份邀请"))?, digest(token));
        let id = st.invites.iter().find(|i| same(i.1.hash.as_bytes(), h.as_bytes())).map(|i| i.0.clone());
        id.map(|id| (st, id)).ok_or_else(|| Fail::missing("这份邀请"))
    }
    pub(super) fn invite_info(&self, token: &str) -> Result<Response> {
        let (st, id) = self.invite(token)?;
        let i = &st.invites[&id];
        let by = st.users.get(&i.created_by).map_or("", |u| &u.name);
        Ok(Response::json(200, &json!({"email": i.email, "name": i.name, "expires_at": i.expires_at, "valid": i.expires_at > Time::now(), "invited_by": by})))
    }
    pub(super) fn invite_accept(&self, req: &Request, token: &str) -> Result<Response> {
        #[derive(Deserialize)]
        struct Accept {
            password: String,
        }
        let (st, id) = self.invite(token)?;
        let a: Accept = body(req, true)?;
        strong(&a.password)?;
        let i = &st.invites[&id];
        let uid = new_id();
        let hash = hash_password(&a.password);
        let who = Who { id: uid.clone(), name: i.name.clone(), email: i.email.clone() };
        self.change(&who, |s, log| {
            let i = s.invites.remove(&id).ok_or_else(|| Fail::missing("这份邀请"))?;
            if i.expires_at <= Time::now() {
                return Err(Fail::precondition("邀请已经过期，请管理员重新生成。"));
            }
            free(s, &i.email)?;
            let auto_groups = i.auto_groups.into_iter().filter(|g| s.groups.contains_key(g)).collect();
            let user = User { password: Some(hash), auto_groups, ..User::new(i.email, i.name, i.role) };
            s.users.insert(uid.clone(), user);
            log.add("user.invite.link.accept", &uid, &[]);
            Ok(())
        })?;
        Ok(Response::json(200, &json!({"success": true})))
    }
}

#[derive(Deserialize)]
struct NewUser {
    #[serde(default)]
    email: String,
    #[serde(default)]
    name: String,
    role: Role,
    #[serde(default)]
    auto_groups: Vec<String>,
    #[serde(default)]
    is_service_user: bool,
}
#[derive(Deserialize)]
struct EditUser {
    role: Role,
    auto_groups: Vec<String>,
    is_blocked: bool,
}
#[derive(Deserialize)]
struct NewInvite {
    email: String,
    name: String,
    role: Role,
    #[serde(default)]
    auto_groups: Vec<String>,
    #[serde(default)]
    expires_in: Option<i64>,
}
/// 邀请默认 3 天有效；秒数限在 1 小时到 1 年。
fn invite_until(secs: Option<i64>) -> Result<Time> {
    let s = secs.filter(|s| *s != 0).unwrap_or(3 * DAY);
    if !(3600..=365 * DAY).contains(&s) {
        return Err(Fail::invalid("邀请的有效期应在 1 小时到 1 年之间。"));
    }
    Ok(Time::now().plus_secs(s))
}

impl Ctx<'_> {
    pub(super) fn users(&self, method: &str, path: &[&str]) -> Result<Option<Response>> {
        match (method, path) {
            ("GET", ["instance", "version"]) => ok(&json!({"management_current_version": env!("CARGO_PKG_VERSION"), "management_update_available": false})),

            ("GET", ["accounts"]) => {
                self.need("accounts", Op::Read)?;
                ok(&json!([self.account()?]))
            }
            ("PUT", ["accounts", id]) => {
                self.need("settings", Op::Update)?;
                if *id != self.st.id {
                    return Err(Fail::missing("这个账号"));
                }
                self.edit_account()?;
                ok(&self.account()?)
            }
            ("DELETE", ["accounts", _]) => {
                self.need("accounts", Op::Delete)?;
                Err(Fail::precondition("不能从网页删除整个网络。请在服务器上停止 wwg-ctl，再删除它的状态目录。"))
            }

            ("GET", ["users"]) => {
                let service = self.req.arg("service_user").map(|v| v == "true");
                let all = self.role.may("users", Op::Read);
                let list = self.st.users.iter().filter(|(id, u)| (all || **id == self.uid) && service.is_none_or(|s| s == u.service));
                ok(&list.map(|(id, u)| user_json(id, u, &self.uid)).collect::<Vec<_>>())
            }
            ("GET", ["users", "current"]) => {
                let mut v = user_json(&self.uid, &self.st.users[&self.uid], &self.uid);
                v["permissions"] = permissions(&self.st, self.role);
                ok(&v)
            }
            ("POST", ["users"]) => self.add_user(),
            ("GET", ["users", "invites"]) => {
                self.need("users", Op::Read)?;
                ok(&self.st.invites.iter().map(|(id, i)| invite_json(id, i, None)).collect::<Vec<_>>())
            }
            ("POST", ["users", "invites"]) => {
                self.need("users", Op::Create)?;
                let n: NewInvite = self.body()?;
                self.grantable(n.role)?;
                let (id, token) = (new_id(), format!("wwi_{}", secret(40)));
                let now = Time::now();
                let i = Invite {
                    hash: digest(&token),
                    email: email(&n.email)?,
                    name: name(&n.name, 100)?,
                    role: n.role,
                    auto_groups: n.auto_groups,
                    created_at: now,
                    created_by: self.uid.clone(),
                    expires_at: invite_until(n.expires_in)?,
                };
                self.change(|s, log| {
                    groups_exist(s, &i.auto_groups)?;
                    s.invites.retain(|_, x| x.email != i.email || x.expires_at > now);
                    free(s, &i.email)?;
                    log.add("user.invite.link.create", &id, &[("email", &i.email)]);
                    s.invites.insert(id.clone(), i.clone());
                    Ok(())
                })?;
                ok(&invite_json(&id, &i, Some(&token)))
            }
            ("DELETE", ["users", "invites", id]) => {
                self.need("users", Op::Delete)?;
                self.change(|s, log| {
                    let i = s.invites.remove(*id).ok_or_else(|| Fail::missing("这份邀请"))?;
                    log.add("user.invite.link.delete", id, &[("email", &i.email)]);
                    Ok(())
                })?;
                gone()
            }
            ("POST", ["users", "invites", id, "regenerate"]) => {
                self.need("users", Op::Update)?;
                #[derive(Deserialize)]
                struct Again {
                    #[serde(default)]
                    expires_in: Option<i64>,
                }
                let secs = if self.req.body.is_empty() { None } else { self.body::<Again>()?.expires_in };
                let (token, until) = (format!("wwi_{}", secret(40)), invite_until(secs)?);
                self.change(|s, log| {
                    let i = s.invites.get_mut(*id).ok_or_else(|| Fail::missing("这份邀请"))?;
                    (i.hash, i.expires_at) = (digest(&token), until);
                    log.add("user.invite.link.regenerate", id, &[("email", &i.email)]);
                    Ok(())
                })?;
                ok(&json!({"invite_token": token, "invite_expires_at": until}))
            }
            ("PUT", ["users", id]) => self.edit_user(id),
            ("DELETE", ["users", id]) => self.drop_user(id),
            ("POST", ["users", _, "invite"]) => {
                self.need("users", Op::Update)?;
                Err(Fail::precondition("控制器不发邮件。请新建邀请链接，自己发给对方。"))
            }
            ("PUT", ["users", id, "password"]) => {
                #[derive(Deserialize)]
                struct Change {
                    old_password: String,
                    new_password: String,
                }
                if *id != self.uid {
                    return Err(Fail::denied("只能修改自己的密码。"));
                }
                let p: Change = self.body()?;
                self.confirm(&p.old_password)?;
                strong(&p.new_password)?;
                let hash = hash_password(&p.new_password);
                self.change(|s, log| {
                    s.users.get_mut(&self.uid).ok_or_else(|| Fail::missing("这个用户"))?.password = Some(hash);
                    // 别处的登录全部作废，密码可能已经泄漏。
                    s.sessions.retain(|h, x| x.user != self.uid || Some(h) == self.session.as_ref());
                    log.add("user.password.change", &self.uid, &[]);
                    Ok(())
                })?;
                gone()
            }

            (_, ["users", id, "tokens", rest @ ..]) => self.tokens(method, id, rest),
            (_, ["wwg", "totp", rest @ ..]) => self.totp(method, rest),
            ("GET", ["events", "network-traffic"]) => {
                self.need("events", Op::Read)?;
                ok(&lock(&self.api.traffic).page(self.req, &self.st)?)
            }
            ("GET", ["events", "audit"]) => {
                self.need("events", Op::Read)?;
                let n = self.req.arg("limit").and_then(|n| n.parse().ok()).unwrap_or(crate::audit::MOST);
                ok(&self.api.store.events(n.min(crate::audit::MOST))?)
            }
            _ => Ok(None),
        }
    }

    /// 再核对一次自己的密码。
    fn confirm(&self, password: &str) -> Result<()> {
        if !self.st.users[&self.uid].local() {
            return Err(Fail::precondition("你用外部身份服务登录，密码和两步验证请在那边设置。"));
        }
        let (now, ip, key) = (Time::now(), self.req.ip(), format!("confirm {}", self.uid));
        self.api.guard.check(ip, &key, now)?;
        if !check_password(password, self.st.users[&self.uid].password.as_deref()) {
            self.api.guard.failed(ip, &key, now);
            return Err(Fail::invalid("现在的密码不对。"));
        }
        self.api.guard.passed(ip, &key);
        Ok(())
    }
    /// 只有所有者能给出所有者的角色，而且要用转让，不能新建。
    fn grantable(&self, r: Role) -> Result<()> {
        if r == Role::Owner { Err(Fail::invalid("所有者只能有一个，请用转让。")) } else { Ok(()) }
    }

    fn add_user(&self) -> Result<Option<Response>> {
        self.need("users", Op::Create)?;
        let n: NewUser = self.body()?;
        self.grantable(n.role)?;
        let id = new_id();
        let password = (!n.is_service_user).then(initial_password);
        let mail = if n.is_service_user { String::new() } else { email(&n.email)? };
        let shown = if n.name.trim().is_empty() && !n.is_service_user { mail.clone() } else { name(&n.name, 100)? };
        let hash = password.as_deref().map(hash_password);
        let u = User { password: hash, auto_groups: n.auto_groups, service: n.is_service_user, ..User::new(mail, shown, n.role) };
        self.change(|s, log| {
            groups_exist(s, &u.auto_groups)?;
            if !u.service {
                free(s, &u.email)?;
            }
            log.add(if u.service { "service.user.create" } else { "user.create" }, &id, &[("name", &u.name), ("email", &u.email)]);
            s.users.insert(id.clone(), u.clone());
            Ok(())
        })?;
        let mut v = user_json(&id, &u, &self.uid);
        if let Some(p) = password {
            v["password"] = p.into();
        }
        ok(&v)
    }

    fn edit_user(&self, id: &str) -> Result<Option<Response>> {
        self.need("users", Op::Update)?;
        let u = self.st.users.get(id).ok_or_else(|| Fail::missing("这个用户"))?;
        let old = json!({"role": u.role, "auto_groups": u.auto_groups, "is_blocked": u.blocked});
        let e: EditUser = self.merge(&old, &[])?;
        self.change(|s, log| {
            groups_exist(s, &e.auto_groups)?;
            let u = s.users.get(id).ok_or_else(|| Fail::missing("这个用户"))?.clone();
            let me = id == self.uid;
            if u.role == Role::Owner && !me {
                return Err(Fail::denied("不能修改所有者。"));
            }
            if me && e.is_blocked {
                return Err(Fail::invalid("不能停用自己。"));
            }
            if e.role != u.role {
                if me {
                    return Err(Fail::invalid("不能修改自己的角色。所有者可以把角色转让给别人。"));
                }
                if e.role == Role::Owner {
                    if self.role != Role::Owner || u.service || e.is_blocked {
                        return Err(Fail::denied("只有所有者能转让所有者角色，而且只能转给没有停用的普通账号。"));
                    }
                    s.users.get_mut(&self.uid).expect("自己一定在").role = Role::Admin;
                    log.add("transferred.owner.role", id, &[]);
                } else {
                    let role = |r: Role| json!(r).as_str().unwrap_or("").to_string();
                    log.add("user.role.update", id, &[("name", &u.name), ("role", &role(e.role))]);
                }
            }
            if e.is_blocked != u.blocked {
                log.add(if e.is_blocked { "user.block" } else { "user.unblock" }, id, &[("name", &u.name)]);
            }
            regroup(s, log, id, e.auto_groups.iter().cloned().collect());
            let x = s.users.get_mut(id).expect("上面刚取过");
            (x.role, x.blocked) = (e.role, e.is_blocked);
            x.pending &= x.blocked;
            if e.is_blocked {
                s.sessions.retain(|_, x| x.user != id);
            }
            Ok(())
        })?;
        ok(&user_json(id, &self.fresh().users[id], &self.uid))
    }

    fn drop_user(&self, id: &str) -> Result<Option<Response>> {
        self.need("users", Op::Delete)?;
        let u = self.st.users.get(id).ok_or_else(|| Fail::missing("这个用户"))?;
        if id == self.uid || u.role == Role::Owner {
            return Err(Fail::denied("不能删除自己，也不能删除所有者。"));
        }
        // 先移出他的设备：移不出去就不删用户，免得留下没有主人的设备。
        let owned: Vec<NodeId> = self.st.peers.iter().filter(|p| p.1.user == id).map(|p| *p.0).collect();
        self.kick(&owned)?;
        for k in self.st.setup_keys.values().filter(|k| k.user == id) {
            let _ = self.api.backend.command(Command::DropCode { id: k.code });
        }
        self.change(|s, log| {
            let u = s.users.remove(id).ok_or_else(|| Fail::missing("这个用户"))?;
            s.setup_keys.retain(|_, k| k.user != id);
            s.tokens.retain(|_, t| t.user != id);
            s.sessions.retain(|_, x| x.user != id);
            log.add(if u.service { "service.user.delete" } else { "user.delete" }, id, &[("name", &u.name), ("email", &u.email)]);
            Ok(())
        })?;
        gone()
    }

    fn tokens(&self, method: &str, id: &str, rest: &[&str]) -> Result<Option<Response>> {
        let u = self.st.users.get(id).ok_or_else(|| Fail::missing("这个用户"))?;
        let op = match method {
            "GET" => Op::Read,
            "POST" => Op::Create,
            _ => Op::Delete,
        };
        if id == self.uid {
            self.need("pats", op)?;
        } else if u.service {
            self.need("users", if op == Op::Read { Op::Read } else { Op::Update })?;
        } else {
            return Err(Fail::denied("只能管理自己和服务账号的访问令牌。"));
        }
        let show = |tid: &str, t: &Token| {
            let mut v = json!({"id": tid, "name": t.name, "expiration_date": t.expiration_date, "created_by": t.created_by, "created_at": t.created_at});
            if !t.last_used.is_never() {
                v["last_used"] = json!(t.last_used);
            }
            v
        };
        let own = |tid: &str| self.st.tokens.get(tid).filter(|t| t.user == id).ok_or_else(|| Fail::missing("这个访问令牌"));
        match (method, rest) {
            ("GET", []) => ok(&self.st.tokens.iter().filter(|t| t.1.user == id).map(|(i, t)| show(i, t)).collect::<Vec<_>>()),
            ("GET", [t]) => ok(&show(t, own(t)?)),
            ("POST", []) => {
                #[derive(Deserialize)]
                struct New {
                    name: String,
                    expires_in: i64,
                }
                let n: New = self.body()?;
                if !(1..=365).contains(&n.expires_in) {
                    return Err(Fail::invalid("有效期应在 1 到 365 天之间。"));
                }
                let (tid, plain, now) = (new_id(), format!("wwp_{}", secret(40)), Time::now());
                let t = Token {
                    user: id.into(),
                    hash: digest(&plain),
                    name: name(&n.name, 100)?,
                    expiration_date: now.plus_secs(n.expires_in * DAY),
                    created_by: self.uid.clone(),
                    created_at: now,
                    last_used: Time::NEVER,
                };
                self.change(|s, log| {
                    if s.tokens.values().filter(|t| t.user == id).count() >= 100 {
                        return Err(Fail::invalid("访问令牌太多，请先删掉不用的。"));
                    }
                    log.add("personal.access.token.create", &tid, &[("name", &t.name), ("username", &u.name)]);
                    s.tokens.insert(tid.clone(), t.clone());
                    Ok(())
                })?;
                ok(&json!({"plain_token": plain, "personal_access_token": show(&tid, &t)}))
            }
            ("DELETE", [t]) => {
                own(t)?;
                self.change(|s, log| {
                    let x = s.tokens.remove(*t).ok_or_else(|| Fail::missing("这个访问令牌"))?;
                    log.add("personal.access.token.delete", t, &[("name", &x.name), ("username", &u.name)]);
                    Ok(())
                })?;
                gone()
            }
            _ => Ok(None),
        }
    }

    fn totp(&self, method: &str, rest: &[&str]) -> Result<Option<Response>> {
        #[derive(Deserialize)]
        struct Ask {
            #[serde(default)]
            password: String,
            #[serde(default)]
            code: String,
        }
        if self.session.is_none() {
            return Err(Fail::denied("两步验证只能在登录后的网页里设置。"));
        }
        let me = &self.st.users[&self.uid];
        match (method, rest) {
            ("GET", []) => ok(&json!({"enabled": me.totp_on(), "required": self.st.settings.local_mfa_enabled && me.local()})),
            ("POST", []) => {
                self.confirm(&self.body::<Ask>()?.password)?;
                if me.totp_on() {
                    return Err(Fail::precondition("两步验证已经开启，要换新的请先关闭。"));
                }
                let t = Totp::new();
                let v = json!({"secret": t.base32(), "uri": t.uri(&me.email)});
                self.change(|s, _| {
                    s.users.get_mut(&self.uid).ok_or_else(|| Fail::missing("这个用户"))?.totp = Some(t);
                    Ok(())
                })?;
                ok(&v)
            }
            ("POST", ["confirm"]) => {
                let a: Ask = self.body()?;
                let codes = self.change(|s, log| {
                    let t = s.users.get_mut(&self.uid).and_then(|u| u.totp.as_mut()).filter(|t| !t.on);
                    let t = t.ok_or_else(|| Fail::precondition("请先生成两步验证的密钥。"))?;
                    if !t.accept(&a.code, Time::now()) {
                        return Err(Fail::invalid("验证码不对，请确认手机的时间准确。"));
                    }
                    log.add("wwg.mfa.enable", &self.uid, &[]);
                    Ok(t.enable())
                })?;
                ok(&json!({"recovery_codes": codes}))
            }
            ("POST", ["disable"]) => {
                let a: Ask = self.body()?;
                self.confirm(&a.password)?;
                let (now, ip, key) = (Time::now(), self.req.ip(), format!("totp {}", self.uid));
                self.api.guard.check(ip, &key, now)?;
                let done = self.change(|s, log| {
                    let u = s.users.get_mut(&self.uid).ok_or_else(|| Fail::missing("这个用户"))?;
                    if u.totp.as_mut().is_some_and(|t| t.on && !t.accept(&a.code, now)) {
                        return Ok(false);
                    }
                    u.totp = None;
                    log.add("wwg.mfa.disable", &self.uid, &[]);
                    Ok(true)
                })?;
                if !done {
                    self.api.guard.failed(ip, &key, now);
                    return Err(Fail::invalid("验证码不对，或已经用过。"));
                }
                Ok(Some(Response::empty(204)))
            }
            _ => Ok(None),
        }
    }

    fn account(&self) -> Result<Value> {
        let st = self.fresh();
        let mut v = serde_json::to_value(&st.settings).expect("总能写成 JSON");
        let pool = match self.api.command(Command::Settings)? {
            Reply::Settings { settings } => settings.pool,
            r => return Err(odd(r)),
        };
        if let Some(p) = pool {
            v["network_range"] = json!(p);
        }
        if let Some(m) = self.api.members()?.first() {
            v["network_range_v6"] = json!(Prefix::new(m.member.ip6.into(), 64));
        }
        v["pq_mlkem_mode"] = "strict".into();
        v["embedded_idp_enabled"] = true.into();
        v["local_auth_disabled"] = false.into();
        v["agent_network_only"] = false.into();
        Ok(json!({
            "id": st.id, "settings": v, "domain": "", "domain_category": "private", "created_at": st.created_at, "created_by": st.created_by,
            "onboarding": {"signup_form_pending": false, "onboarding_flow_pending": false},
        }))
    }
    fn edit_account(&self) -> Result<()> {
        #[derive(Deserialize)]
        struct Edit {
            settings: Value,
        }
        #[derive(Deserialize)]
        struct Ranges {
            network_range: Option<Prefix>,
        }
        let Value::Object(new) = self.body::<Edit>()?.settings else { return Err(Fail::invalid("settings 应是一个对象。")) };
        let ranges: Ranges = typed(Value::Object(new.clone()))?;
        let old = self.st.settings.clone();
        let mut v = serde_json::to_value(&old).expect("总能写成 JSON");
        let o = v.as_object_mut().expect("是对象");
        for (k, x) in new {
            match (o.get_mut(&k), x) {
                (Some(Value::Object(a)), Value::Object(b)) => a.extend(b),
                (_, x) => drop(o.insert(k, x)),
            }
        }
        let mut s: Settings = typed(v)?;
        s.dns_domain = s.dns_domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if s.dns_domain.is_empty() {
            s.dns_domain = DOMAIN.into();
        }
        if !crate::plan::domain(&s.dns_domain, false) {
            return Err(Fail::invalid("设备域名后缀应是合法的域名，至少两段，例如 wwg.internal。"));
        }
        if !(3600..=180 * 86400).contains(&s.peer_login_expiration) {
            return Err(Fail::invalid("设备登录有效期应在 1 小时到 180 天之间。"));
        }
        if !(600..=180 * 86400).contains(&s.peer_inactivity_expiration) {
            return Err(Fail::invalid("设备闲置过期时间应在 10 分钟到 180 天之间。"));
        }
        // 地址段由控制器管，先改它：不合法时什么都不变。
        if let (Some(p), Reply::Settings { mut settings }) = (ranges.network_range, self.api.command(Command::Settings)?)
            && settings.pool != Some(p)
        {
            settings.pool = Some(p);
            self.api.command(Command::Configure { settings })?;
            let mut log = Log::default();
            log.add("account.network.range.update", &self.st.id, &[("network_range", &p.to_string())]);
            self.api.store.log(&self.who, log);
        }
        self.change(|st, log| {
            for g in [&s.ipv6_enabled_groups, &s.jwt_allow_groups, &s.peer_expose_groups] {
                if g != &s.jwt_allow_groups {
                    groups_exist(st, g)?;
                }
            }
            let logged = |s: &Settings| (s.extra.network_traffic_logs_groups.clone(), s.extra.network_traffic_packet_counter_enabled);
            if s.extra.network_traffic_logs_groups != old.extra.network_traffic_logs_groups {
                groups_exist(st, &s.extra.network_traffic_logs_groups)?;
            }
            let (was, now) = (old.extra.network_traffic_logs_enabled, s.extra.network_traffic_logs_enabled);
            if now && was && logged(&old) != logged(&s) {
                log.add("wwg.traffic.update", &st.id, &[]);
            }
            let flags = [
                (was, now, "wwg.traffic.enable", "wwg.traffic.disable"),
                (
                    old.peer_login_expiration_enabled,
                    s.peer_login_expiration_enabled,
                    "account.setting.peer.login.expiration.enable",
                    "account.setting.peer.login.expiration.disable",
                ),
                (
                    old.peer_inactivity_expiration_enabled,
                    s.peer_inactivity_expiration_enabled,
                    "account.peer.inactivity.expiration.enable",
                    "account.peer.inactivity.expiration.disable",
                ),
                (
                    old.groups_propagation_enabled,
                    s.groups_propagation_enabled,
                    "account.setting.group.propagation.enable",
                    "account.setting.group.propagation.disable",
                ),
                (
                    old.extra.peer_approval_enabled,
                    s.extra.peer_approval_enabled,
                    "account.setting.peer.approval.enable",
                    "account.setting.peer.approval.disable",
                ),
                (
                    old.routing_peer_dns_resolution_enabled,
                    s.routing_peer_dns_resolution_enabled,
                    "account.setting.routing.peer.dns.resolution.enable",
                    "account.setting.routing.peer.dns.resolution.disable",
                ),
                (old.lazy_connection_enabled, s.lazy_connection_enabled, "account.setting.lazy.connection.enable", "account.setting.lazy.connection.disable"),
            ];
            for (_, now, on, off) in flags.iter().filter(|f| f.0 != f.1) {
                log.add(if *now { on } else { off }, &st.id, &[]);
            }
            if old.peer_login_expiration != s.peer_login_expiration {
                log.add("account.setting.peer.login.expiration.update", &st.id, &[("seconds", &s.peer_login_expiration.to_string())]);
            }
            if old.peer_inactivity_expiration != s.peer_inactivity_expiration {
                log.add("account.peer.inactivity.expiration.update", &st.id, &[("seconds", &s.peer_inactivity_expiration.to_string())]);
            }
            if old.dns_domain != s.dns_domain {
                log.add("account.dns.domain.update", &st.id, &[("dns_domain", &s.dns_domain)]);
            }
            st.settings = s;
            Ok(())
        })?;
        // 有效期变了，让等着的线程重算下次醒来的时刻。
        self.api.nudge();
        Ok(())
    }
}

fn invite_json(id: &str, i: &Invite, token: Option<&str>) -> Value {
    let mut v = json!({
        "id": id, "email": i.email, "name": i.name, "role": i.role, "auto_groups": i.auto_groups,
        "expires_at": i.expires_at, "created_at": i.created_at, "expired": i.expires_at <= Time::now(),
    });
    if let Some(t) = token {
        v["invite_token"] = t.into();
    }
    v
}
