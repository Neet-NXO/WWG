//! 审计日志：每行一个 JSON，只追加。满 16 MB 换一个文件，旧的留一份。

use crate::util::Time;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

const FILE: &str = "audit.jsonl";
const OLD: &str = "audit.1.jsonl";
const FULL: u64 = 16 << 20;
/// 一次最多给出这么多条。
pub const MOST: usize = 10_000;

/// 操作的代码和说明。没有前缀 `wwg.` 的，代码与 NetBird 相同。
const NAMES: &[(&str, &str)] = &[
    ("account.create", "建立账号"),
    ("account.dns.domain.update", "修改设备域名后缀"),
    ("account.network.range.update", "修改网络地址段"),
    ("account.peer.inactivity.expiration.disable", "关闭设备闲置过期"),
    ("account.peer.inactivity.expiration.enable", "开启设备闲置过期"),
    ("account.peer.inactivity.expiration.update", "修改设备闲置过期时间"),
    ("account.setting.group.propagation.disable", "关闭用户组同步到设备"),
    ("account.setting.group.propagation.enable", "开启用户组同步到设备"),
    ("account.setting.lazy.connection.disable", "关闭按需连接"),
    ("account.setting.lazy.connection.enable", "开启按需连接"),
    ("account.setting.peer.approval.disable", "关闭设备审批"),
    ("account.setting.peer.approval.enable", "开启设备审批"),
    ("account.setting.peer.login.expiration.disable", "关闭设备登录过期"),
    ("account.setting.peer.login.expiration.enable", "开启设备登录过期"),
    ("account.setting.peer.login.expiration.update", "修改设备登录有效期"),
    ("account.setting.routing.peer.dns.resolution.disable", "关闭由路由设备解析域名"),
    ("account.setting.routing.peer.dns.resolution.enable", "开启由路由设备解析域名"),
    ("dashboard.login", "登录控制台"),
    ("dns.setting.disabled.management.group.add", "停止管理一个组的 DNS"),
    ("dns.setting.disabled.management.group.delete", "恢复管理一个组的 DNS"),
    ("dns.zone.create", "新建域名区"),
    ("dns.zone.delete", "删除域名区"),
    ("dns.zone.record.create", "新建域名记录"),
    ("dns.zone.record.delete", "删除域名记录"),
    ("dns.zone.record.update", "修改域名记录"),
    ("dns.zone.update", "修改域名区"),
    ("exit.node.create", "新建出口"),
    ("exit.node.delete", "删除出口"),
    ("exit.node.update", "修改出口"),
    ("group.add", "新建组"),
    ("group.delete", "删除组"),
    ("group.update", "修改组"),
    ("identityprovider.create", "新建身份服务"),
    ("identityprovider.delete", "删除身份服务"),
    ("identityprovider.update", "修改身份服务"),
    ("integration.create", "新建对接"),
    ("integration.delete", "删除对接"),
    ("integration.update", "修改对接"),
    ("nameserver.group.add", "新建域名服务器"),
    ("nameserver.group.delete", "删除域名服务器"),
    ("nameserver.group.update", "修改域名服务器"),
    ("network.create", "新建内网"),
    ("network.delete", "删除内网"),
    ("network.resource.create", "新建内网资源"),
    ("network.resource.delete", "删除内网资源"),
    ("network.resource.update", "修改内网资源"),
    ("network.router.create", "新建内网路由设备"),
    ("network.router.delete", "删除内网路由设备"),
    ("network.router.update", "修改内网路由设备"),
    ("network.update", "修改内网"),
    ("peer.approval.revoke", "收回设备的批准"),
    ("peer.approve", "批准设备"),
    ("peer.group.add", "设备加入组"),
    ("peer.group.delete", "设备移出组"),
    ("peer.inactivity.expiration.disable", "关闭这台设备的闲置过期"),
    ("peer.inactivity.expiration.enable", "开启这台设备的闲置过期"),
    ("peer.ip.update", "修改设备地址"),
    ("peer.job.create", "让设备收集诊断资料"),
    ("peer.login.expiration.disable", "关闭这台设备的登录过期"),
    ("peer.login.expiration.enable", "开启这台设备的登录过期"),
    ("peer.login.expire", "设备登录过期"),
    ("peer.rename", "设备改名"),
    ("peer.setupkey.add", "设备用安装密钥加入"),
    ("peer.user.add", "用户加入设备"),
    ("personal.access.token.create", "新建访问令牌"),
    ("personal.access.token.delete", "删除访问令牌"),
    ("policy.add", "新建策略"),
    ("policy.delete", "删除策略"),
    ("policy.update", "修改策略"),
    ("posture.check.create", "新建合规检查"),
    ("posture.check.delete", "删除合规检查"),
    ("posture.check.update", "修改合规检查"),
    ("resource.group.add", "资源加入组"),
    ("resource.group.delete", "资源移出组"),
    ("route.add", "新建路由"),
    ("route.delete", "删除路由"),
    ("route.update", "修改路由"),
    ("service.user.create", "新建服务账号"),
    ("service.user.delete", "删除服务账号"),
    ("setupkey.add", "新建安装密钥"),
    ("setupkey.delete", "删除安装密钥"),
    ("setupkey.group.add", "安装密钥增加自动加入的组"),
    ("setupkey.group.delete", "安装密钥减少自动加入的组"),
    ("setupkey.overuse", "安装密钥次数用尽"),
    ("setupkey.revoke", "作废安装密钥"),
    ("setupkey.update", "修改安装密钥"),
    ("transferred.owner.role", "转让所有者"),
    ("user.approve", "批准用户"),
    ("user.block", "停用用户"),
    ("user.create", "新建用户"),
    ("user.delete", "删除用户"),
    ("user.group.add", "用户增加自动加入的组"),
    ("user.group.delete", "用户减少自动加入的组"),
    ("user.invite.link.accept", "接受邀请"),
    ("user.invite.link.create", "新建邀请链接"),
    ("user.invite.link.delete", "删除邀请链接"),
    ("user.invite.link.regenerate", "重新生成邀请链接"),
    ("user.join", "用户用身份服务登记"),
    ("user.password.change", "修改密码"),
    ("user.peer.delete", "删除设备"),
    ("user.peer.login", "设备重新登录"),
    ("user.reject", "拒绝用户"),
    ("user.role.update", "修改用户角色"),
    ("user.unblock", "恢复用户"),
    ("wwg.exit.route.create", "新建出口路由表"),
    ("wwg.exit.route.delete", "删除出口路由表"),
    ("wwg.exit.route.update", "修改出口路由表"),
    ("wwg.job.delete", "删除诊断资料"),
    ("wwg.job.download", "下载诊断资料"),
    ("wwg.key.rotate", "更换网络密钥"),
    ("wwg.login.fail", "登录失败"),
    ("wwg.mail.update", "修改发信服务器"),
    ("wwg.mfa.disable", "关闭两步验证"),
    ("wwg.mfa.enable", "开启两步验证"),
    ("wwg.peer.leave", "设备离开网络"),
    ("wwg.peer.pending", "设备等待批准"),
    ("wwg.settings.update", "修改 WWG 设置"),
    ("wwg.speedtest.start", "发起测速"),
    ("wwg.traffic.disable", "停止记录流量"),
    ("wwg.traffic.enable", "开始记录流量"),
    ("wwg.traffic.update", "修改流量记录的范围"),
    ("wwg.user.password.reset", "在服务器上重设用户的密码"),
];
/// 全部操作的代码和说明。
pub fn all() -> impl Iterator<Item = &'static (&'static str, &'static str)> {
    NAMES.iter()
}
pub fn describe(code: &str) -> &str {
    NAMES.binary_search_by_key(&code, |n| n.0).map_or(code, |i| NAMES[i].1)
}

/// 谁做的。控制器自己做的为空。
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Who {
    pub id: String,
    pub name: String,
    pub email: String,
}

/// 与 NetBird 的字段相同。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Event {
    pub id: String,
    pub timestamp: Time,
    #[serde(default)]
    pub activity: String,
    pub activity_code: String,
    pub initiator_id: String,
    pub initiator_name: String,
    pub initiator_email: String,
    pub target_id: String,
    pub meta: Map<String, Value>,
}

/// 一次改动产生的记录，改动成功写盘之后才追加到文件里。
#[derive(Default)]
pub struct Log(pub Vec<(&'static str, String, Map<String, Value>)>);
impl Log {
    /// `meta` 的值都是字符串。
    pub fn add(&mut self, code: &'static str, target: impl ToString, meta: &[(&str, &str)]) {
        let meta = meta.iter().map(|(k, v)| (k.to_string(), Value::from(*v))).collect();
        self.0.push((code, target.to_string(), meta));
    }
}

pub struct Audit {
    dir: PathBuf,
    file: File,
    size: u64,
    next: u64,
}
impl Audit {
    pub fn open(dir: &Path) -> io::Result<Audit> {
        let mut file = open(&dir.join(FILE))?;
        let size = file.seek(SeekFrom::End(0))?;
        let mut a = Audit { dir: dir.into(), file, size, next: 1 };
        if size > 0 && a.tail(FILE, 1)?.1 != b'\n' {
            // 上次写到一半断了电。补上换行，坏的那一行读的时候跳过。
            a.file.write_all(b"\n")?;
            a.size += 1;
        }
        a.next = a.recent(1)?.first().and_then(|e| e.id.parse::<u64>().ok()).unwrap_or(0) + 1;
        Ok(a)
    }

    pub fn append(&mut self, who: &Who, log: Log) -> io::Result<()> {
        if log.0.is_empty() {
            return Ok(());
        }
        if self.size >= FULL {
            std::fs::rename(self.dir.join(FILE), self.dir.join(OLD))?;
            self.file = open(&self.dir.join(FILE))?;
            self.size = 0;
        }
        let mut b = vec![];
        for (code, target_id, meta) in log.0 {
            let e = Event {
                id: self.next.to_string(),
                timestamp: Time::now(),
                activity: String::new(),
                activity_code: code.into(),
                initiator_id: who.id.clone(),
                initiator_name: who.name.clone(),
                initiator_email: who.email.clone(),
                target_id,
                meta,
            };
            self.next += 1;
            serde_json::to_writer(&mut b, &e)?;
            b.push(b'\n');
        }
        self.file.write_all(&b)?;
        self.size += b.len() as u64;
        self.file.sync_data()
    }

    /// 最后一条的编号，还没有时为 0。
    pub fn last(&self) -> u64 {
        self.next - 1
    }
    /// 最近的 `n` 条，新的在前。
    pub fn recent(&self, n: usize) -> io::Result<Vec<Event>> {
        let mut out = vec![];
        for name in [FILE, OLD] {
            // 一条大多在 300 字节上下；不够就多读一些。
            let mut take = (n as u64 - out.len() as u64) * 512 + 4096;
            loop {
                let (b, _, whole) = match self.tail(name, take) {
                    Ok(x) => x,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => break,
                    Err(e) => return Err(e),
                };
                // 没有读到文件开头时，第一行多半不完整。
                let from = if whole { 0 } else { b.iter().position(|c| *c == b'\n').map_or(b.len(), |i| i + 1) };
                let lines = b[from..].split(|c| *c == b'\n').rev().filter(|l| !l.is_empty());
                let got: Vec<Event> = lines.filter_map(|l| serde_json::from_slice(l).ok()).take(n - out.len()).collect();
                if got.len() + out.len() >= n || whole {
                    out.extend(got);
                    break;
                }
                take *= 4;
            }
            if out.len() >= n {
                break;
            }
        }
        for e in &mut out {
            e.activity = describe(&e.activity_code).into();
        }
        Ok(out)
    }

    /// 文件末尾的若干字节、最后一个字节、是不是整个文件。
    fn tail(&self, name: &str, n: u64) -> io::Result<(Vec<u8>, u8, bool)> {
        let mut f = File::open(self.dir.join(name))?;
        let size = f.seek(SeekFrom::End(0))?;
        f.seek(SeekFrom::Start(size.saturating_sub(n)))?;
        let mut b = vec![];
        f.read_to_end(&mut b)?;
        let last = b.last().copied().unwrap_or(0);
        Ok((b, last, size <= n))
    }
}

pub fn open(p: &Path) -> io::Result<File> {
    let mut o = OpenOptions::new();
    o.append(true).create(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o.open(p)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::tests::Temp;

    #[test]
    fn names_are_sorted() {
        assert!(NAMES.is_sorted_by_key(|n| n.0));
        assert_eq!((describe("group.add"), describe("没有的")), ("新建组", "没有的"));
    }

    #[test]
    fn survives_restart_and_torn_lines() {
        let t = Temp::new();
        let who = Who { id: "u".into(), name: "甲".into(), email: "a@b".into() };
        let mut a = Audit::open(&t.0).unwrap();
        for i in 0..300 {
            let mut l = Log::default();
            l.add("group.add", i, &[("name", &"组".repeat(i % 200))]);
            a.append(&who, l).unwrap();
        }
        drop(a);
        // 最后一行只写了一半。
        let f = t.0.join(FILE);
        let mut b = std::fs::read(&f).unwrap();
        b.truncate(b.len() - 9);
        std::fs::write(&f, b).unwrap();
        let mut a = Audit::open(&t.0).unwrap();
        let mut l = Log::default();
        l.add("group.delete", "x", &[]);
        a.append(&who, l).unwrap();
        let all = a.recent(MOST).unwrap();
        assert_eq!(all.len(), 300);
        assert_eq!((all[0].id.as_str(), all[0].activity.as_str(), all[1].target_id.as_str(), all[299].id.as_str()), ("300", "删除组", "298", "1"));
        assert_eq!(a.recent(2).unwrap(), all[..2]);
    }

    #[test]
    fn rolls_over() {
        let t = Temp::new();
        let mut a = Audit::open(&t.0).unwrap();
        for i in 0..5 {
            let mut l = Log::default();
            l.add("group.add", i, &[]);
            a.append(&Who::default(), l).unwrap();
            if i == 2 {
                a.size = FULL;
            }
        }
        let ids: Vec<String> = a.recent(4).unwrap().into_iter().map(|e| e.target_id).collect();
        assert_eq!(ids, ["4", "3", "2", "1"]);
        assert_eq!(Audit::open(&t.0).unwrap().next, 6);
    }
}
