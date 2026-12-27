//! 外部身份服务的设置，以及用它登录。
//!
//! 认人只看“哪个身份服务、那边的用户编号”，不看邮箱：别处同名的邮箱不能冒领这里的账号。

use super::*;
use crate::fetch;
use crate::oidc::{PATIENCE, Person};
use crate::util::{new_id, percent};
use serde::Deserialize;
use std::collections::BTreeSet;

/// 从身份服务跳回来时是跨站的，所以这个 cookie 要用 Lax；它只证明登录是在这个浏览器里开始的。
const STATE: &str = "wwg_sso";
const BACK: &str = "/api/wwg/login/callback";
/// 同时等待批准的用户。身份服务可能谁都能注册，不能让陌生人把磁盘写满。
const PENDING: usize = 100;
/// 从一次登录里最多取这么多个组。
const GROUPS: usize = 100;

fn unreachable(why: String) -> Fail {
    Fail::new(502, format!("没有登录成功：{why}。"))
}

impl Api {
    pub(super) fn providers(&self) -> Result<Response> {
        let st = self.store.get();
        let all: Vec<Value> = st.iter().flat_map(|s| &s.idps).map(|(id, p)| json!({"id": id, "type": p.kind, "name": p.name})).collect();
        Ok(Response::json(200, &all))
    }
    /// 浏览器直接打开的两个网址，所以出错时回到登录页，把原因放在 `#` 后面。
    pub(super) fn sso(&self, req: &Request, id: Option<&str>) -> Response {
        let r = self.guard.check(req.ip(), "sso", Time::now()).and_then(|()| match id {
            Some(id) => self.leave(req, id),
            None => self.come_back(req),
        });
        r.unwrap_or_else(|f| Response::empty(302).with("Location", format!("/#sso_error={}", percent(&f.message))))
    }
    fn leave(&self, req: &Request, id: &str) -> Result<Response> {
        let st = self.store.get().ok_or_else(|| Fail::precondition("还没有建立管理员。"))?;
        let p = st.idps.get(id).ok_or_else(|| Fail::missing("这个身份服务"))?;
        let safe = req.tls || self.opts.proxied;
        let host = req.header("host").filter(|h| !h.is_empty()).ok_or_else(|| Fail::bad("请求缺少 Host 头。"))?;
        let back = format!("{}://{host}{BACK}", if safe { "https" } else { "http" });
        let (to, state) = self.sso.begin(id, p, &back, st.settings.peer_login_select_account_enabled).map_err(unreachable)?;
        let cookie = format!("{STATE}={state}; Path=/api/wwg/login; Max-Age={PATIENCE}; HttpOnly; SameSite=Lax{}", if safe { "; Secure" } else { "" });
        Ok(Response::empty(302).with("Location", to).with("Set-Cookie", cookie))
    }
    fn come_back(&self, req: &Request) -> Result<Response> {
        let stale = || Fail::denied("这次登录已经过期，或者不是在这个浏览器里开始的，请重新登录。");
        let state = req.arg("state").unwrap_or("");
        if !same(state.as_bytes(), req.cookie(STATE).unwrap_or("").as_bytes()) {
            return Err(stale());
        }
        let (id, turn) = self.sso.take(state).ok_or_else(stale)?;
        let from = req.ip().map(|a| a.to_string()).unwrap_or_default();
        let fail = |f: Fail| {
            self.guard.failed(req.ip(), "sso", Time::now());
            let mut log = Log::default();
            log.add("wwg.login.fail", "", &[("reason", &f.message), ("ip", &from)]);
            self.store.log(&Who::default(), log);
            f
        };
        let st = self.store.get().ok_or_else(stale)?;
        let p = st.idps.get(&id).ok_or_else(stale)?;
        let Some(code) = req.arg("code").filter(|c| !c.is_empty()) else {
            let why = ["error_description", "error"].iter().find_map(|k| req.arg(k)).unwrap_or("没有给出授权码");
            return Err(fail(unreachable(why.chars().take(200).collect())));
        };
        let claim = match st.settings.jwt_groups_claim_name.trim() {
            "" => "groups",
            c => c,
        };
        let who = self.sso.finish(p, &turn, code, st.settings.jwt_groups_enabled.then_some(claim)).map_err(|e| fail(unreachable(e)))?;
        let token = self.admit(&id, who, &from).map_err(fail)?;
        self.guard.passed(req.ip(), "sso");
        Ok(Response::empty(302).with("Location", "/").with("Set-Cookie", self.cookie(req, &token, SESSION)))
    }

    /// 身份服务已经证明了是谁，让他登录；第一次来的登记成普通用户。
    fn admit(&self, idp: &str, p: Person, from: &str) -> Result<String> {
        let now = Time::now();
        let key = Some((idp.to_string(), p.sub));
        let find = |s: &State| s.users.iter().find(|u| u.1.idp == key).map(|u| u.0.clone());
        let id = self.store.get().as_deref().and_then(find).unwrap_or_else(new_id);
        let who = Who { id: id.clone(), name: p.name.clone(), email: p.email.clone() };
        let token = secret(43);
        // 先记下来的（登记、同步的组）要保存，所以不让登录的原因作为结果返回，不当作出错。
        let refused = self.change(&who, |s, log| {
            let groups: BTreeSet<&str> = p.groups.iter().flatten().map(|g| g.trim()).filter(|g| name(g, 100).is_ok() && *g != ALL).take(GROUPS).collect();
            let sync = s.settings.jwt_groups_enabled;
            let allow = &s.settings.jwt_allow_groups;
            if sync && !allow.is_empty() && !allow.iter().any(|a| groups.contains(a.as_str())) {
                return Err(Fail::denied("你不在允许登录的用户组里，请联系管理员。"));
            }
            let id = find(s).unwrap_or(id);
            if !s.users.contains_key(&id) {
                let hold = s.settings.extra.user_approval_required;
                if hold && s.users.values().filter(|u| u.pending).count() >= PENDING {
                    return Err(Fail::denied("等待批准的用户太多，请联系管理员。"));
                }
                let u = User { idp: key.clone(), pending: hold, blocked: hold, ..User::new(String::new(), p.name.clone(), Role::User) };
                s.users.insert(id.clone(), u);
                log.add("user.join", &id, &[("name", &p.name), ("email", &p.email)]);
            }
            let u = s.users.get_mut(&id).expect("刚刚放进去");
            (u.email, u.name) = (p.email.clone(), p.name.clone());
            if u.pending {
                return Ok(Some("已经登记。等管理员批准之后，你就可以登录了。"));
            }
            if u.blocked {
                return Ok(Some("这个账号已被停用，请联系管理员。"));
            }
            u.last_login = now;
            if sync {
                // 管理员另外给的组不动，只换上次同步来的那些。
                let own: BTreeSet<String> = u.auto_groups.iter().filter(|g| !u.synced.contains(g)).cloned().collect();
                let mut ids = BTreeSet::new();
                for g in groups {
                    ids.insert(s.groups.iter().find(|x| x.1.name == g).map(|x| x.0.clone()).unwrap_or_else(|| {
                        let id = new_id();
                        s.groups.insert(id.clone(), Group { name: g.into(), jwt: true, ..Default::default() });
                        log.add("group.add", &id, &[("name", g)]);
                        id
                    }));
                }
                regroup(s, log, &id, own.union(&ids).cloned().collect());
                s.users.get_mut(&id).expect("一直都在").synced = ids.difference(&own).cloned().collect();
            }
            s.sessions.retain(|_, x| x.expires > now);
            s.sessions.insert(digest(&token), Session { user: id.clone(), created_at: now, expires: now.plus_secs(SESSION) });
            log.add("dashboard.login", &id, &[("ip", from)]);
            Ok(None)
        })?;
        refused.map_or(Ok(token), |why| Err(Fail::denied(why)))
    }
}

/// 用户自动加入的组换成 `will`；打开了同步时，他的设备跟着进出。
pub(super) fn regroup(s: &mut State, log: &mut Log, id: &str, will: BTreeSet<String>) {
    let Some(u) = s.users.get_mut(id) else { return };
    let was: BTreeSet<String> = std::mem::replace(&mut u.auto_groups, will.iter().cloned().collect()).into_iter().collect();
    u.synced.retain(|g| will.contains(g));
    let owned: Vec<NodeId> = s.peers.iter().filter(|p| p.1.user == id).map(|p| *p.0).collect();
    let spread = s.settings.groups_propagation_enabled;
    for (code, add, g) in will.difference(&was).map(|g| ("user.group.add", true, g)).chain(was.difference(&will).map(|g| ("user.group.delete", false, g))) {
        let Some(group) = s.groups.get_mut(g) else { continue };
        log.add(code, id, &[("group", &group.name), ("group_id", g)]);
        if spread && group.name != ALL {
            for p in &owned {
                if add {
                    group.peers.insert(*p)
                } else {
                    group.peers.remove(p)
                };
            }
        }
    }
}

#[derive(Deserialize)]
struct Edit {
    #[serde(rename = "type")]
    kind: IdpKind,
    name: String,
    issuer: String,
    client_id: String,
    #[serde(default)]
    client_secret: String,
}
fn show(id: &str, p: &Idp) -> Value {
    json!({"id": id, "type": p.kind, "name": p.name, "issuer": p.issuer, "client_id": p.client_id})
}

impl Ctx<'_> {
    pub(super) fn sso(&self, method: &str, path: &[&str]) -> Result<Option<Response>> {
        let find = |id: &str| self.st.idps.get(id).ok_or_else(|| Fail::missing("这个身份服务"));
        match (method, path) {
            ("GET", ["identity-providers"]) => {
                self.need("identity_providers", Op::Read)?;
                ok(&self.st.idps.iter().map(|(i, p)| show(i, p)).collect::<Vec<_>>())
            }
            ("GET", ["identity-providers", id]) => {
                self.need("identity_providers", Op::Read)?;
                ok(&show(id, find(id)?))
            }
            ("POST", ["identity-providers"]) => {
                self.need("identity_providers", Op::Create)?;
                self.put_idp(&new_id(), None)
            }
            ("PUT", ["identity-providers", id]) => {
                self.need("identity_providers", Op::Update)?;
                self.put_idp(id, Some(find(id)?))
            }
            ("DELETE", ["identity-providers", id]) => {
                self.need("identity_providers", Op::Delete)?;
                self.change(|s, log| {
                    let p = s.idps.remove(*id).ok_or_else(|| Fail::missing("这个身份服务"))?;
                    let users = &s.users;
                    s.sessions.retain(|_, x| !users.get(&x.user).is_some_and(|u| u.idp.as_ref().is_some_and(|i| i.0 == *id)));
                    log.add("identityprovider.delete", id, &[("name", &p.name)]);
                    Ok(())
                })?;
                gone()
            }
            ("POST", ["users", id, "approve"]) => {
                self.need("users", Op::Update)?;
                self.change(|s, log| {
                    let u = s.users.get_mut(*id).ok_or_else(|| Fail::missing("这个用户"))?;
                    if !std::mem::take(&mut u.pending) {
                        return Err(Fail::precondition("这个用户没有在等待批准。"));
                    }
                    u.blocked = false;
                    log.add("user.approve", id, &[("name", &u.name), ("email", &u.email)]);
                    Ok(())
                })?;
                ok(&user_json(id, &self.fresh().users[*id], &self.uid))
            }
            ("DELETE", ["users", id, "reject"]) => {
                self.need("users", Op::Update)?;
                self.change(|s, log| {
                    if !s.users.get(*id).ok_or_else(|| Fail::missing("这个用户"))?.pending {
                        return Err(Fail::precondition("这个用户没有在等待批准。"));
                    }
                    let u = s.users.remove(*id).expect("上面刚取过");
                    log.add("user.reject", id, &[("name", &u.name), ("email", &u.email)]);
                    Ok(())
                })?;
                gone()
            }
            _ => Ok(None),
        }
    }

    fn put_idp(&self, id: &str, old: Option<&Idp>) -> Result<Option<Response>> {
        let e: Edit = match old {
            Some(p) => self.merge(p, &[])?,
            None => self.body()?,
        };
        let trim = |s: &str, what: &str| match s.trim() {
            "" => Err(Fail::invalid(format!("请填写{what}。"))),
            s if s.len() > 2000 || s.chars().any(char::is_control) => Err(Fail::invalid(format!("{what}不对。"))),
            s => Ok(s.to_string()),
        };
        let secret = match (e.client_secret.trim(), old) {
            ("", Some(p)) => p.client_secret.clone(),
            (s, _) => trim(s, "客户端密钥")?,
        };
        let p = Idp {
            kind: e.kind,
            name: name(&e.name, 100)?,
            issuer: trim(&e.issuer, "签发地址")?,
            client_id: trim(&e.client_id, "客户端编号")?,
            client_secret: secret,
        };
        if !fetch::safe(&p.issuer) {
            return Err(Fail::invalid("签发地址应以 https:// 开头；只有身份服务就在本机时才能用 http。"));
        }
        // 两个身份服务可能各有一个编号为 1 的用户。
        if old.is_some_and(|o| o.issuer != p.issuer) && self.st.users.values().any(|u| u.idp.as_ref().is_some_and(|i| i.0 == id)) {
            return Err(Fail::precondition("已经有用户用它登录过，不能再改签发地址。请另建一个。"));
        }
        self.api.sso.check(&p.issuer).map_err(|e| Fail::invalid(format!("用不了这个签发地址：{e}。")))?;
        self.change(|s, log| {
            if old.is_some() && !s.idps.contains_key(id) {
                return Err(Fail::missing("这个身份服务"));
            }
            log.add(if old.is_some() { "identityprovider.update" } else { "identityprovider.create" }, id, &[("name", &p.name), ("issuer", &p.issuer)]);
            s.idps.insert(id.into(), p.clone());
            Ok(())
        })?;
        ok(&show(id, &p))
    }
}
