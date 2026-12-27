//! 远程任务：请一台设备收集诊断资料。设备自己打包，经它和控制器之间的加密连接交来，只存在这里，由管理员下载。
//!
//! 最多留 [`KEEP`] 份、[`ROOM`] 字节、[`DAYS`] 天，旧的自动删除。

use super::*;
use crate::util::new_id;
use serde::Deserialize;
use std::io::Write;
use std::path::PathBuf;
use wwg_control::bundle::{Collect, Hide};

const KEEP: usize = 50;
const ROOM: u64 = 100 << 20;
const DAYS: i64 = 7;
/// 界面上的一份日志是这么多行。
const LINES: u32 = 1000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Status {
    Pending,
    Succeeded,
    Failed,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Params {
    /// 先记录 `bundle_for_time` 分钟，再收集。
    bundle_for: bool,
    bundle_for_time: u32,
    log_file_count: u32,
    anonymize: bool,
    /// `strict` 连内网地址和设备名称也隐去。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    anonymize_level: String,
    #[serde(default, skip_serializing)]
    upload_url: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Job {
    id: String,
    peer: NodeId,
    by: String,
    created: Time,
    done: Option<Time>,
    status: Status,
    error: Option<String>,
    params: Params,
    size: u64,
}
impl Job {
    fn json(&self) -> Value {
        let mut v = json!({
            "id": self.id, "created_at": self.created, "triggered_by": self.by, "status": self.status,
            "workload": {"type": "bundle", "parameters": self.params, "result": {}},
        });
        // 没有的就不写：定义里不许是 null。
        if let Some(t) = self.done {
            v["completed_at"] = json!(t);
        }
        if let Some(e) = &self.error {
            v["failed_reason"] = json!(e);
        }
        if self.status == Status::Succeeded {
            v["workload"]["result"]["upload_key"] = json!(self.id);
        }
        v
    }
    fn end(&mut self, r: std::result::Result<u64, String>) {
        self.done = Some(Time::now());
        match r {
            Ok(n) => (self.status, self.size) = (Status::Succeeded, n),
            Err(e) => (self.status, self.error) = (Status::Failed, Some(e)),
        }
    }
}

/// 每次一个 `编号.json`，交完了再有一个 `编号.zip`，没有交完的是 `编号.part`。
pub(super) struct Jobs {
    dir: PathBuf,
    /// 新的在前。
    all: Mutex<Vec<Job>>,
}
impl Jobs {
    pub(super) fn open(dir: &Path) -> io::Result<Jobs> {
        let dir = dir.join("jobs");
        std::fs::create_dir_all(&dir)?;
        let mut all: Vec<Job> = vec![];
        for f in std::fs::read_dir(&dir)? {
            let p = f?.path();
            match p.extension().and_then(|e| e.to_str()) {
                Some("json") => all.extend(std::fs::read(&p).ok().and_then(|b| serde_json::from_slice(&b).ok())),
                Some("zip") if p.with_extension("json").exists() => {}
                _ => drop(std::fs::remove_file(&p)),
            }
        }
        all.sort_by_key(|j| std::cmp::Reverse(j.created));
        let jobs = Jobs { dir, all: Mutex::default() };
        for j in all.iter_mut().filter(|j| j.status == Status::Pending) {
            j.end(Err("控制台重新启动了，这次没有收集完".into()));
            jobs.save(j)?;
        }
        *lock(&jobs.all) = all;
        jobs.expire(Time::now());
        Ok(jobs)
    }
    fn file(&self, id: &str, kind: &str) -> PathBuf {
        self.dir.join(format!("{id}.{kind}"))
    }
    fn save(&self, j: &Job) -> io::Result<()> {
        crate::store::write(&self.dir, &format!("{}.json", j.id), &serde_json::to_vec(j).expect("总能写成 JSON"))
    }
    fn wipe(&self, id: &str) {
        ["part", "zip", "json"].iter().for_each(|k| drop(std::fs::remove_file(self.file(id, k))));
    }
    /// 去掉太久、太多的，返回下一份到期的时刻。
    pub(super) fn expire(&self, now: Time) -> Option<Time> {
        let ends = |j: &Job| j.created.plus_secs(DAYS * 86_400);
        let (mut n, mut room) = (0, 0);
        let mut all = lock(&self.all);
        all.retain(|j| {
            (n, room) = (n + 1, room + j.size);
            let stays = j.status == Status::Pending || ends(j) > now && n <= KEEP && room <= ROOM;
            if !stays {
                self.wipe(&j.id);
            }
            stays
        });
        all.iter().map(ends).filter(|t| *t > now).min()
    }
    /// 设备删除了，它的也不留。
    pub(super) fn forget(&self, peer: &NodeId) {
        self.drop(|j| j.peer == *peer);
    }
    fn drop(&self, which: impl Fn(&Job) -> bool) {
        lock(&self.all).retain(|j| {
            let gone = which(j);
            if gone {
                self.wipe(&j.id);
            }
            !gone
        });
    }
    /// 设备交来的一段，或者结果。只在事件线程里调用。
    pub(super) fn take(&self, e: Event) {
        let (id, r) = match e {
            Event::Piece { job, at, data } => (job, Ok(Some((at, data)))),
            Event::Packed { job, result } => (job, result.map(|()| None)),
            _ => return,
        };
        let mut all = lock(&self.all);
        let Some(j) = all.iter_mut().find(|j| j.id == id && j.status == Status::Pending) else { return };
        let part = self.file(&id, "part");
        let done = match r {
            Ok(Some((at, data))) => match append(&part, at, &data) {
                Ok(()) => return,
                Err(e) => Err(format!("写不进磁盘：{e}")),
            },
            Ok(None) => finish(&part, &self.file(&id, "zip")).map_err(|e| format!("写不进磁盘：{e}")),
            Err(e) => Err(e),
        };
        if done.is_err() {
            let _ = std::fs::remove_file(&part);
        }
        j.end(done);
        if let Err(e) = self.save(j) {
            eprintln!("远程任务的结果没有保存：{e}");
        }
    }
}
fn append(p: &Path, at: u64, data: &[u8]) -> io::Result<()> {
    let mut f = crate::audit::open(p)?;
    if f.metadata()?.len() != at {
        return Err(io::Error::other("前面的部分不完整"));
    }
    f.write_all(data)
}
fn finish(part: &Path, zip: &Path) -> io::Result<u64> {
    // 在 Windows 上，只读打开的文件不能落盘。
    let f = std::fs::OpenOptions::new().append(true).open(part)?;
    f.sync_all()?;
    let size = f.metadata()?.len();
    drop(f);
    std::fs::rename(part, zip)?;
    Ok(size)
}

impl Ctx<'_> {
    pub(super) fn jobs(&self, method: &str, path: &[&str]) -> Result<Option<Response>> {
        let jobs = &self.api.jobs;
        let missing = || Fail::missing("这次远程任务");
        let find = |id: &str| lock(&jobs.all).iter().find(|j| j.id == id).cloned().ok_or_else(missing);
        match (method, path) {
            ("GET", ["peers", id, "jobs", rest @ ..]) if rest.len() < 2 => {
                self.need("remote_jobs", Op::Read)?;
                let peer = peer_id(id)?;
                peer_exists(&self.st, &peer).map_err(|_| Fail::missing("这台设备"))?;
                match rest {
                    [job] => ok(&find(job).ok().filter(|j| j.peer == peer).ok_or_else(missing)?.json()),
                    _ => ok(&lock(&jobs.all).iter().filter(|j| j.peer == peer).map(Job::json).collect::<Vec<_>>()),
                }
            }
            ("POST", ["peers", id, "jobs"]) => self.add_job(peer_id(id)?),
            // 里面有设备的日志、路由和防火墙规则，比别的都详细，所以能发起的人才能下载。
            ("GET", ["wwg", "jobs", id, "bundle"]) => {
                self.need("remote_jobs", Op::Create)?;
                let j = find(id)?;
                let b = std::fs::read(jobs.file(&j.id, "zip")).map_err(|_| Fail::missing("这份诊断资料"))?;
                self.note_job("wwg.job.download", &j.peer);
                let name = self.api.members()?.into_iter().find(|m| m.member.id == j.peer).map_or(String::new(), |m| m.member.name + "-");
                let day: String = json!(j.created).as_str().unwrap_or("").chars().take(19).filter(char::is_ascii_digit).collect();
                let r = Response { code: 200, kind: "application/zip", headers: vec![], body: http::Body::Bytes(b) };
                Ok(Some(r.with("Content-Disposition", format!("attachment; filename=\"wwg-{name}{day}.zip\""))))
            }
            ("DELETE", ["wwg", "jobs", id]) => {
                self.need("remote_jobs", Op::Delete)?;
                let j = find(id)?;
                if j.status == Status::Pending {
                    return Err(Fail::conflict("这台设备正在收集诊断资料，请等它完成。"));
                }
                jobs.drop(|x| x.id == j.id);
                self.note_job("wwg.job.delete", &j.peer);
                gone()
            }
            _ => Ok(None),
        }
    }
    fn note_job(&self, what: &'static str, peer: &NodeId) {
        let mut log = Log::default();
        log.add(what, peer, &[("name", &self.api.title(&self.st, peer))]);
        self.api.store.log(&self.who, log);
    }
    fn add_job(&self, peer: NodeId) -> Result<Option<Response>> {
        #[derive(Deserialize)]
        struct New {
            workload: Workload,
        }
        #[derive(Deserialize)]
        struct Workload {
            #[serde(rename = "type")]
            kind: String,
            parameters: Params,
        }
        self.need("remote_jobs", Op::Create)?;
        let Workload { kind, parameters: p } = self.body::<New>()?.workload;
        if kind != "bundle" {
            return Err(Fail::invalid("远程任务的种类只能是 bundle。"));
        }
        if p.bundle_for && !(1..=5).contains(&p.bundle_for_time) || !(1..=1000).contains(&p.log_file_count) {
            return Err(Fail::invalid("记录时间应在 1 到 5 分钟之间，日志应在 1 到 1000 份之间。"));
        }
        let hide = match (p.anonymize, p.anonymize_level.as_str()) {
            (false, _) => Hide::Nothing,
            (_, "" | "default") => Hide::Public,
            (_, "strict") => Hide::All,
            _ => return Err(Fail::invalid("anonymize_level 应是 default 或 strict。")),
        };
        if !p.upload_url.is_empty() {
            return Err(Fail::invalid("诊断资料只交到控制台，不上传到别处，请不要填写 upload_url。"));
        }
        let info = &self.st.peers.get(&peer).ok_or_else(|| Fail::missing("这台设备"))?.info;
        if lock(&self.api.away).contains_key(&peer) {
            return Err(Fail::precondition("这台设备不在线。"));
        }
        if !info.jobs {
            return Err(Fail::precondition("这台设备没有允许远程任务，请先在设备上运行 wwg set remote_jobs=true。"));
        }
        let minutes = if p.bundle_for { p.bundle_for_time } else { 0 };
        let order = Collect { id: new_id(), minutes, lines: p.log_file_count * LINES, hide };
        let job = Job {
            id: order.id.clone(),
            peer,
            by: self.uid.clone(),
            created: Time::now(),
            done: None,
            status: Status::Pending,
            error: None,
            params: p,
            size: 0,
        };
        let jobs = &self.api.jobs;
        {
            let mut all = lock(&jobs.all);
            if all.iter().any(|j| j.peer == peer && j.status == Status::Pending) {
                return Err(Fail::conflict("这台设备正在收集诊断资料，请等它完成。"));
            }
            jobs.save(&job).map_err(|e| Fail::internal(format!("没有开始：写不进磁盘（{e}）。")))?;
            all.insert(0, job.clone());
        }
        if let Err(e) = self.api.backend.collect(&peer, &order) {
            jobs.drop(|j| j.id == order.id);
            return Err(Fail::precondition(format!("{e}。")));
        }
        self.note_job("peer.job.create", &peer);
        self.api.nudge(); // 到期的时刻变了，太多的也在那里清理
        Ok(Some(Response::json(201, &job.json())))
    }
}
