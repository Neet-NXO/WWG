//! 只追加的记录文件：每行一个 JSON，保留 7 天。
//!
//! 写满或者用了半程就换一个文件，旧的只留一份，所以占用有上限。丢几条不要紧，不等写进磁盘。

use crate::util::Time;
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

pub const KEEP: i64 = 7 * 86_400;

pub trait Stamped {
    fn at(&self) -> Time;
}
pub struct Roll {
    /// 正在写的和旧的一份。
    paths: [PathBuf; 2],
    full: u64,
    /// 有了第一条才建立文件。
    now: Option<Now>,
}
struct Now {
    file: File,
    size: u64,
    /// 这个文件是何时开始的。
    since: Time,
}
impl Roll {
    /// 两份文件各不超过 full 字节多一点。
    pub fn open(dir: &Path, name: &str, full: u64) -> Roll {
        let paths = [dir.join(format!("{name}.jsonl")), dir.join(format!("{name}.1.jsonl"))];
        for p in &paths {
            // 最后一次写入都过期了，里面就没有还能看的。
            let age = std::fs::metadata(p).and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok());
            if age.is_some_and(|a| a.as_secs() > KEEP as u64) {
                let _ = std::fs::remove_file(p);
            }
        }
        Roll { paths, full, now: None }
    }
    pub fn append<T: Serialize + DeserializeOwned + Stamped>(&mut self, all: &[T]) -> io::Result<()> {
        let now = Time::now();
        let mut f = match self.now.take() {
            Some(f) => f,
            None => self.start::<T>(now)?,
        };
        if f.size >= self.full || f.since.plus_secs(KEEP / 2) < now {
            std::fs::rename(&self.paths[0], &self.paths[1])?;
            f = self.start::<T>(now)?;
        }
        let mut b = vec![];
        for e in all {
            serde_json::to_writer(&mut b, e)?;
            b.push(b'\n');
        }
        f.file.write_all(&b)?;
        f.size += b.len() as u64;
        self.now = Some(f);
        Ok(())
    }
    fn start<T: DeserializeOwned + Stamped>(&self, now: Time) -> io::Result<Now> {
        let mut file = crate::audit::open(&self.paths[0])?;
        let size = file.metadata()?.len();
        let first = lines::<T>(&self.paths[0]).next();
        if size > 0 {
            file.write_all(b"\n")?; // 上次可能只写了半行
        }
        Ok(Now { file, size, since: first.map_or(now, |e| e.at()) })
    }
    /// 全部还没有过期的，旧的在前。一条条读，不会一起放进内存。
    pub fn read<T: DeserializeOwned + Stamped>(&self) -> impl Iterator<Item = T> + use<T> {
        let oldest = Time::now().plus_secs(-KEEP);
        lines::<T>(&self.paths[1]).chain(lines(&self.paths[0])).filter(move |e| e.at() >= oldest)
    }
}
fn lines<T: DeserializeOwned>(path: &Path) -> impl Iterator<Item = T> + use<T> {
    let f = File::open(path).ok().map(BufReader::new);
    f.into_iter().flat_map(|f| f.split(b'\n').map_while(io::Result::ok)).filter_map(|l| serde_json::from_slice(&l).ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::tests::Temp;

    impl Stamped for (Time, u32) {
        fn at(&self) -> Time {
            self.0
        }
    }

    #[test]
    fn rolls_over_and_forgets() {
        let t = Temp::new();
        let now = Time::now();
        let row = |days: i64, n: u32| (now.plus_secs(-days * 86_400), n);
        let all = |r: &Roll| r.read::<(Time, u32)>().map(|e| e.1).collect::<Vec<_>>();
        let mut r = Roll::open(&t.0, "x", 1 << 20);
        assert!(all(&r).is_empty());
        r.append(&[row(8, 1), row(5, 2), row(0, 3)]).unwrap();
        assert_eq!(all(&r), [2, 3]);
        // 坏掉的半行跳过；第一条是 8 天前的，所以换一个文件。
        std::fs::OpenOptions::new().append(true).open(t.0.join("x.jsonl")).unwrap().write_all(b"[1,").unwrap();
        let mut r = Roll::open(&t.0, "x", 40);
        r.append(&[row(0, 4), row(0, 5)]).unwrap();
        assert!(all(&r) == [2, 3, 4, 5] && t.0.join("x.1.jsonl").exists());
        // 写满了再换，更旧的一份删掉。
        r.append(&[row(0, 6)]).unwrap();
        assert_eq!(all(&r), [4, 5, 6]);
    }
}
