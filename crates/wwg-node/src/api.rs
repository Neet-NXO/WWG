//! 本地接口：每行一个 JSON 请求，应答也是每行一个 JSON；一次请求可以有几行应答，最后一行带 `"end": true`。
//! 只接受本机的管理员：靠套接字文件或命名管道的权限。
use serde_json::{Value, json};
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::mpsc::{Receiver, Sender, channel};
use wwg_carrier::Waker;

pub struct Call {
    pub req: Value,
    out: Sender<Value>,
}
impl Call {
    /// 本进程自己提出的请求。
    pub fn local(req: Value, out: Sender<Value>) -> Call {
        Call { req, out }
    }
    /// 中间的一行。对方已经断开时返回 false。
    pub fn line(&self, v: Value) -> bool {
        self.out.send(v).is_ok()
    }
    /// 最后一行。
    pub fn end(self, mut v: Value) {
        v["end"] = true.into();
        let _ = self.out.send(v);
    }
    pub fn fail(self, why: impl std::fmt::Display) {
        self.end(json!({ "error": why.to_string() }));
    }
}

/// 把请求送进事件循环，并叫醒它。
#[derive(Clone)]
pub struct Line {
    tx: Sender<Call>,
    waker: Waker,
}
impl Line {
    /// 事件循环已经结束时返回空。
    fn send(&self, req: Value) -> Option<Receiver<Value>> {
        let (out, rx) = channel();
        self.tx.send(Call { req, out }).ok()?;
        self.waker.wake();
        Some(rx)
    }
    /// 只有一行应答的请求，等到答复为止。不能在事件循环自己的线程里调用。
    pub fn ask(&self, req: Value) -> Result<Value, String> {
        let v = self.send(req).and_then(|rx| rx.iter().find(|v| v["end"] == true)).ok_or("控制器正在退出")?;
        v["error"].as_str().map_or(Ok(()), |e| Err(e.to_string())).map(|()| v)
    }
}

pub struct Api {
    rx: Receiver<Call>,
    line: Line,
    path: PathBuf,
    shut: Arc<AtomicBool>,
}
impl Api {
    pub fn line(&self) -> Line {
        self.line.clone()
    }
    pub fn next(&self) -> Option<Call> {
        self.rx.try_recv().ok()
    }
}
impl Drop for Api {
    fn drop(&mut self) {
        if cfg!(unix) {
            self.shut.store(true, Relaxed);
            let _ = os::connect(&self.path); // 让 accept 返回，线程随之结束
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// 一个请求最长多少字节。自定义路由表可能有上万个网段。
const MOST: u64 = 4 << 20;

/// 一个连接：读请求、交给主线程、把应答写回。
fn serve(conn: impl io::Read + Write, line: &Line) -> io::Result<()> {
    let mut r = BufReader::new(conn);
    loop {
        let mut s = String::new();
        if io::Read::take(&mut r, MOST).read_line(&mut s)? == 0 {
            return Ok(());
        }
        let Some(rx) = line.send(serde_json::from_str(&s).unwrap_or(Value::Null)) else { return Ok(()) };
        let mut done = false;
        for v in rx {
            done = v["end"] == true;
            writeln!(r.get_mut(), "{v}")?;
            r.get_mut().flush()?;
        }
        if !done {
            return Ok(()); // 服务停了，没有答复完：断开，对方才不会一直等
        }
    }
}

impl Api {
    pub fn open(path: &Path, waker: Waker) -> io::Result<Api> {
        let mut l = os::Listener::bind(path)?;
        let (tx, rx) = channel();
        let line = Line { tx, waker };
        let own = line.clone();
        let shut = Arc::new(AtomicBool::new(false));
        let done = shut.clone();
        std::thread::Builder::new().name("api".into()).spawn(move || {
            while !done.load(Relaxed) {
                let Ok(c) = l.accept() else {
                    // 多半是描述符用完了，稍等再试，免得空转。
                    std::thread::sleep(std::time::Duration::from_millis(200));
                    continue;
                };
                let line = own.clone();
                let _ = std::thread::Builder::new().name("api-conn".into()).stack_size(128 << 10).spawn(move || serve(c, &line));
            }
        })?;
        Ok(Api { rx, line, path: path.into(), shut })
    }
}

/// 服务关着的时候：只等着被重新打开，此外什么都不做。
#[cfg(target_os = "macos")]
pub fn rest(path: &Path) -> io::Result<()> {
    let mut l = os::Listener::bind(path)?;
    share(path)?;
    loop {
        let Ok(mut c) = l.accept() else {
            std::thread::sleep(std::time::Duration::from_millis(200));
            continue;
        };
        let wait = Some(std::time::Duration::from_secs(5));
        // 对方连上就断开时，macOS 不让再设时限。界面查看服务在不在就是这样，不能因此退出。
        if c.set_read_timeout(wait).and(c.set_write_timeout(wait)).is_err() {
            continue;
        }
        let mut s = String::new();
        let _ = BufReader::new(io::Read::take(&mut c, MOST)).read_line(&mut s);
        let req: Value = serde_json::from_str(&s).unwrap_or_default();
        let v = match req["cmd"].as_str() {
            Some("status") => json!({ "state": "已关闭", "joined": false, "off": true, "end": true }),
            Some("start") => json!({ "ok": true, "end": true }),
            Some("stop") => json!({ "ok": true, "end": true }),
            _ => json!({ "error": "WWG 已关闭，请先打开：wwg service on", "end": true }),
        };
        let _ = writeln!(c, "{v}");
        if req["cmd"] == "start" {
            return std::fs::remove_file(path);
        }
    }
}
/// 让本机的管理员（admin 组）不输入密码也能使用，图形界面要靠它。接口里没有能读写任意文件或运行程序的命令，
/// 不会因此多得到 root 的权限。
#[cfg(target_os = "macos")]
pub fn share(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::{PermissionsExt, chown};
    const ADMIN: u32 = 80;
    for (p, mode) in [(path.parent(), 0o750), (Some(path), 0o660)] {
        let Some(p) = p else { continue };
        chown(p, None, Some(ADMIN))?;
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode))?;
    }
    Ok(())
}

#[cfg(windows)]
use crate::win as os;
#[cfg(unix)]
mod os {
    use std::io;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    use std::os::unix::net::UnixListener;
    pub use std::os::unix::net::UnixStream;
    use std::path::Path;

    pub struct Listener(UnixListener);
    impl Listener {
        pub fn bind(path: &Path) -> io::Result<Listener> {
            if connect(path).is_ok() {
                return Err(io::Error::new(io::ErrorKind::AddrInUse, format!("已经有一个服务在使用 {}", path.display())));
            }
            let _ = std::fs::remove_file(path);
            if let Some(d) = path.parent() {
                std::fs::DirBuilder::new().recursive(true).mode(0o700).create(d)?;
            }
            let l = UnixListener::bind(path)?;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
            Ok(Listener(l))
        }
        pub fn accept(&mut self) -> io::Result<UnixStream> {
            self.0.accept().map(|x| x.0)
        }
    }
    pub fn connect(path: &Path) -> io::Result<UnixStream> {
        UnixStream::connect(path)
    }
}

/// 默认的接口位置。Windows 上在 ProtectedPrefix\\Administrators 之下，只有管理员能建立，别的程序无法抢先冒充。
pub fn default_path(name: &str) -> PathBuf {
    if cfg!(windows) {
        format!(r"\\.\pipe\ProtectedPrefix\Administrators\{name}").into()
    } else if cfg!(target_os = "linux") {
        format!("/run/{name}/sock").into()
    } else {
        format!("/var/run/{name}/sock").into()
    }
}

/// 发一个请求，逐行处理应答。
pub fn call(path: &Path, req: &Value, mut each: impl FnMut(&Value)) -> Result<Value, String> {
    let c = os::connect(path).map_err(|e| match e.kind() {
        io::ErrorKind::PermissionDenied => "没有权限，请用管理员身份运行".to_string(),
        _ => format!("后台服务没有运行（{}：{e}）", path.display()),
    })?;
    let io = |e: io::Error| format!("与后台服务通信失败：{e}");
    writeln!(&c, "{req}").map_err(io)?;
    for line in BufReader::new(&c).lines() {
        let v: Value = serde_json::from_str(&line.map_err(io)?).map_err(|e| format!("应答不合格式：{e}"))?;
        if v["end"] == true {
            return match v["error"].as_str() {
                Some(e) => Err(e.into()),
                None => Ok(v),
            };
        }
        each(&v);
    }
    Err("后台服务中断了连接".into())
}
