//! 日志写到标准错误，由系统服务管理器收着。另外在内存里留最近的几百行，收集诊断资料时用：在前台运行、
//! 或者系统没有日志服务时，以前的输出找不回来。平常很少有新的日志，这里几乎不占地方。
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Mutex, OnceLock, PoisonError};
use wwg_base::unix_ms;

const LINES: usize = 300;
/// 一行最多留这么多字节。
const WIDE: usize = 1000;
/// 临时记录详细过程时，最多留这么多字节，太多了就丢掉开头的。
const TRACE: usize = 4 << 20;

#[derive(Default)]
struct Kept {
    lines: VecDeque<String>,
    bytes: usize,
}
impl Kept {
    fn push(&mut self, line: String, lines: usize, bytes: usize) {
        self.bytes += line.len();
        self.lines.push_back(line);
        while self.lines.len() > lines || self.bytes > bytes {
            self.bytes -= self.lines.pop_front().map_or(0, |l| l.len());
        }
    }
    fn text(&self) -> String {
        self.lines.iter().flat_map(|l| [l.as_str(), "\n"]).collect()
    }
}
static LAST: Mutex<Kept> = Mutex::new(Kept { lines: VecDeque::new(), bytes: 0 });
static DETAIL: Mutex<Kept> = Mutex::new(Kept { lines: VecDeque::new(), bytes: 0 });
static RECORDING: AtomicBool = AtomicBool::new(false);

/// 时刻，UTC，到毫秒。
pub fn stamp() -> String {
    let ms = unix_ms();
    let ((y, m, d), s) = (wwg_carrier::date(ms / 86_400_000), ms / 1000 % 86_400);
    format!("{y}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{:03}Z", s / 3600, s / 60 % 60, s % 60, ms % 1000)
}
fn line(s: &str) -> String {
    let mut n = s.len().min(WIDE);
    while !s.is_char_boundary(n) {
        n -= 1;
    }
    format!("{} {}", stamp(), &s[..n])
}
fn hold(m: &Mutex<Kept>) -> std::sync::MutexGuard<'_, Kept> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

pub fn log(s: &str) {
    eprintln!("{s}");
    hold(&LAST).push(line(s), LINES, usize::MAX);
}
/// 内存里留着的。
pub fn last() -> String {
    hold(&LAST).text()
}

/// 环境变量里要求了把详细过程写到标准错误。
fn asked() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("WWG_TRACE").is_some())
}
/// 要不要记详细的过程。
pub fn tracing() -> bool {
    RECORDING.load(Relaxed) || asked()
}
pub fn trace(s: std::fmt::Arguments<'_>) {
    if asked() {
        eprintln!("{:.3} {s}", (unix_ms() % 10_000_000) as f64 * 1e-3);
    }
    if RECORDING.load(Relaxed) {
        hold(&DETAIL).push(line(&s.to_string()), usize::MAX, TRACE);
    }
}
/// 开始在内存里记详细的过程，或者停下并取出来。
pub fn record(on: bool) -> String {
    RECORDING.store(on, Relaxed);
    std::mem::take(&mut *hold(&DETAIL)).text()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn keeps_the_latest() {
        let mut k = Kept::default();
        (0..10).for_each(|i| k.push(i.to_string(), 3, usize::MAX));
        assert_eq!(k.text(), "7\n8\n9\n");
        k.push("abcdef".into(), 9, 7);
        assert_eq!((k.text().as_str(), k.bytes), ("9\nabcdef\n", 7));
        let (long, now) = (line(&"长".repeat(WIDE)), stamp());
        assert!(long.len() <= now.len() + 1 + WIDE && now.len() == 24 && now.as_str() > "2026-12-01", "{now}");
    }
}
