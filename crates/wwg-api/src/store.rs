//! 全部状态放在内存里，改动时整个写盘。先写成功再生效：写不进去就报错，什么都不变。

use crate::audit::{Audit, Event, Log, MOST, Who};
use crate::error::{Fail, Result};
use crate::model::State;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex, PoisonError, RwLock};

const FILE: &str = "console.json";

pub struct Store {
    dir: PathBuf,
    /// 还没有建立管理员时为空。
    now: RwLock<Option<Arc<State>>>,
    /// 同时只有一个改动。
    write: Mutex<Audit>,
    /// 记了新的操作就响一声，好让外发的线程醒来。
    pub bell: Sender<()>,
    ear: Mutex<Option<Receiver<()>>>,
}
impl Store {
    pub fn open(dir: &Path) -> io::Result<Store> {
        std::fs::create_dir_all(dir)?;
        let state = match std::fs::read(dir.join(FILE)) {
            Ok(b) => Some(Arc::new(serde_json::from_slice::<State>(&b).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{FILE} 损坏：{e}")))?)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        };
        let (bell, ear) = channel();
        Ok(Store { dir: dir.into(), now: RwLock::new(state), write: Mutex::new(Audit::open(dir)?), bell, ear: Mutex::new(Some(ear)) })
    }
    /// 听 `bell` 的一头，只能拿走一次。
    pub fn ear(&self) -> Option<Receiver<()>> {
        self.ear.lock().unwrap_or_else(PoisonError::into_inner).take()
    }
    pub fn get(&self) -> Option<Arc<State>> {
        self.now.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// 在副本上改，写盘成功后换上去，再记审计。`f` 出错时什么都不变。
    pub fn change<T>(&self, who: &Who, f: impl FnOnce(&mut State, &mut Log) -> Result<T>) -> Result<T> {
        let mut audit = self.write.lock().unwrap_or_else(PoisonError::into_inner);
        let old = self.get().ok_or_else(|| Fail::precondition("还没有建立管理员。"))?;
        let (mut new, mut log) = (State::clone(&old), Log::default());
        let out = f(&mut new, &mut log)?;
        if new != *old {
            self.save(&new)?;
            *self.now.write().unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(new));
        }
        self.note(&mut audit, who, log);
        Ok(out)
    }
    /// 首次建立。两个人同时来，只有一个成功。
    pub fn init(&self, state: State, who: &Who, log: Log) -> Result<()> {
        let mut audit = self.write.lock().unwrap_or_else(PoisonError::into_inner);
        if self.get().is_some() {
            return Err(Fail::precondition("已经建立过管理员了，请直接登录。"));
        }
        self.save(&state)?;
        *self.now.write().unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(state));
        self.note(&mut audit, who, log);
        Ok(())
    }
    pub fn log(&self, who: &Who, log: Log) {
        self.note(&mut self.write.lock().unwrap_or_else(PoisonError::into_inner), who, log);
    }
    pub fn events(&self, n: usize) -> Result<Vec<Event>> {
        let audit = self.write.lock().unwrap_or_else(PoisonError::into_inner);
        audit.recent(n).map_err(|e| Fail::internal(format!("读不出审计日志：{e}")))
    }
    /// 最后一条的编号。
    pub fn last(&self) -> u64 {
        self.write.lock().unwrap_or_else(PoisonError::into_inner).last()
    }
    /// 编号在 `id` 之后的，旧的在前，最多 `most` 条。积得太多时，最旧的读不到。
    pub fn after(&self, id: u64, most: usize) -> io::Result<Vec<Event>> {
        let audit = self.write.lock().unwrap_or_else(PoisonError::into_inner);
        let mut all = audit.recent(audit.last().saturating_sub(id).min(MOST as u64) as usize)?;
        all.retain(|e| e.id.parse().is_ok_and(|x: u64| x > id));
        all.reverse();
        all.truncate(most);
        Ok(all)
    }
    fn save(&self, s: &State) -> Result<()> {
        let b = serde_json::to_vec(s).expect("状态总能写成 JSON");
        write(&self.dir, FILE, &b).map_err(|e| Fail::internal(format!("改动没有保存：写不进磁盘（{e}）。")))
    }
    /// 改动已经生效，这时记不下来只能写到标准错误。
    fn note(&self, audit: &mut Audit, who: &Who, log: Log) {
        if log.0.is_empty() {
            return;
        }
        if let Err(e) = audit.append(who, log) {
            eprintln!("审计日志写不进去：{e}");
        }
        let _ = self.bell.send(());
    }
}

/// 先写临时文件再改名，中途断电也不会留下半个文件。只有本用户可读。
pub fn write(dir: &Path, name: &str, b: &[u8]) -> io::Result<()> {
    let tmp = dir.join(format!("{name}.tmp"));
    let _ = std::fs::remove_file(&tmp);
    let mut f = crate::audit::open(&tmp)?;
    f.write_all(b)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, dir.join(name))?;
    #[cfg(unix)]
    std::fs::File::open(dir)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::util::{Time, new_id};
    use std::collections::BTreeMap;

    pub struct Temp(pub PathBuf);
    impl Temp {
        pub fn new() -> Temp {
            let d = std::env::temp_dir().join(format!("wwg-api-{}", new_id()));
            std::fs::create_dir_all(&d).unwrap();
            Temp(d)
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    pub fn blank() -> State {
        let v = serde_json::json!({"id": "a", "created_at": Time::now(), "created_by": "", "users": {}, "groups": {}});
        State { groups: BTreeMap::new(), ..serde_json::from_value(v).unwrap() }
    }

    #[test]
    fn failed_changes_leave_no_trace() {
        let t = Temp::new();
        let s = Store::open(&t.0).unwrap();
        let who = Who::default();
        assert_eq!(s.change(&who, |_, _| Ok(())).unwrap_err().code, 412);
        s.init(blank(), &who, Log::default()).unwrap();
        assert_eq!(s.init(blank(), &who, Log::default()).unwrap_err().code, 412);
        let r: Result<()> = s.change(&who, |st, l| {
            st.id = "b".into();
            l.add("group.add", 1, &[]);
            Err(Fail::invalid("不行"))
        });
        assert!(r.is_err() && s.get().unwrap().id == "a" && s.events(9).unwrap().is_empty());
        s.change(&who, |st, l| {
            st.id = "b".into();
            l.add("group.add", 1, &[]);
            Ok(())
        })
        .unwrap();
        // 写不进去：报错，内存里也不变。
        let block = t.0.join("console.json.tmp");
        std::fs::create_dir(&block).unwrap();
        let change = |st: &mut State, _: &mut Log| {
            st.id = "c".into();
            Ok(())
        };
        let e = s.change(&who, change).unwrap_err();
        assert!(e.code == 500 && s.get().unwrap().id == "b", "{e:?}");
        std::fs::remove_dir(&block).unwrap();
        let s = Store::open(&t.0).unwrap();
        assert_eq!((s.get().unwrap().id.as_str(), s.events(9).unwrap().len()), ("b", 1));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for f in ["console.json", "audit.jsonl"] {
                assert_eq!(std::fs::metadata(t.0.join(f)).unwrap().permissions().mode() & 0o777, 0o600);
            }
        }
    }
}
