//! 后台服务的开始与结束：Unix 的终止信号，Windows 的 Ctrl-C 与服务管理器。
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use wwg_carrier::Waker;

static STOP: AtomicBool = AtomicBool::new(false);
static WAKER: OnceLock<Waker> = OnceLock::new();

pub fn stopping() -> bool {
    STOP.load(Relaxed)
}

/// 会在信号处理函数里调用，因此只写一个原子变量，再做一次唤醒用的系统调用。
fn stop() {
    STOP.store(true, Relaxed);
    if let Some(w) = WAKER.get() {
        w.wake();
    }
}

/// 收到 Ctrl-C 或终止信号时正常退出，以便还原路由和 DNS。
pub fn catch(waker: Waker) {
    let _ = WAKER.set(waker);
    os::catch();
}

/// 告诉 systemd 服务已就绪（`READY=1`）或正在停止（`STOPPING=1`）。不是由它启动的，什么也不做。
pub fn notify(what: &str) {
    #[cfg(target_os = "linux")]
    if let Some(at) = std::env::var_os("NOTIFY_SOCKET") {
        use std::os::linux::net::SocketAddrExt;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::net::{SocketAddr, UnixDatagram};
        let to = match at.as_bytes() {
            [b'@', name @ ..] => SocketAddr::from_abstract_name(name),
            _ => SocketAddr::from_pathname(&at),
        };
        // 通知不到也不影响隧道，systemd 会自己记下超时。
        let _ = to.and_then(|to| UnixDatagram::unbound()?.send_to_addr(what.as_bytes(), &to));
    }
    #[cfg(not(target_os = "linux"))]
    let _ = what;
}

#[cfg(unix)]
mod os {
    pub fn catch() {
        extern "C" fn on(_: libc::c_int) {
            super::stop();
        }
        for s in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
            // 安全性：处理函数只做信号处理期间允许的事，见 `stop`。
            unsafe { libc::signal(s, on as extern "C" fn(libc::c_int) as libc::sighandler_t) };
        }
    }
}

#[cfg(windows)]
mod os {
    use windows_sys::Win32::System::Console::{CTRL_BREAK_EVENT, CTRL_C_EVENT, SetConsoleCtrlHandler};

    pub fn catch() {
        unsafe extern "system" fn on(kind: u32) -> i32 {
            super::stop();
            if kind != CTRL_C_EVENT && kind != CTRL_BREAK_EVENT {
                // 关窗口、注销时，这里一返回进程就会被结束；给主线程留出还原设置的时间。
                std::thread::sleep(std::time::Duration::from_secs(10));
            }
            1
        }
        // 安全性：处理函数在系统新开的线程里运行，只用到线程安全的静态变量。
        unsafe { SetConsoleCtrlHandler(Some(on), 1) };
    }
}

/// macOS 的后台服务，由 launchd 启动和看护。
#[cfg(target_os = "macos")]
pub mod mac {
    use std::fs;
    use std::io::{self, Write};
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink};
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::time::Duration;

    /// 图形界面的标识。系统设置的“登录项与扩展”里，据此把服务归到它的名下。
    const APP: &str = "io.github.neet-nxo.wwg";
    /// 只有 root 能改的目录。不直接放 /usr/local/bin：装了 Homebrew 的 Intel 机器上，普通用户能改那里的文件，
    /// 而服务以 root 运行。
    const DIR: &str = "/Library/PrivilegedHelperTools";
    const EXE: &str = "/Library/PrivilegedHelperTools/wwg";
    /// 方便在终端里使用。
    const LINK: &str = "/usr/local/bin/wwg";

    fn label(name: &str) -> String {
        // wwg-ctl → ….wwg.ctl
        format!("io.github.neet-nxo.{}", name.replace('-', "."))
    }
    fn plist(name: &str) -> PathBuf {
        format!("/Library/LaunchDaemons/{}.plist", label(name)).into()
    }
    pub fn log(name: &str) -> PathBuf {
        format!("/Library/Logs/WWG/{name}.log").into()
    }

    fn launchctl(args: &[&str]) -> Result<(), String> {
        let o = Command::new("/bin/launchctl").args(args).output().map_err(|e| e.to_string())?;
        if o.status.success() { Ok(()) } else { Err(String::from_utf8_lossy(&o.stderr).trim().into()) }
    }
    /// 停止服务并等它还原完网络设置。没有在运行也不算错。
    fn halt(name: &str) {
        let target = format!("system/{}", label(name));
        let _ = launchctl(&["bootout", &target]);
        for _ in 0..200 {
            if launchctl(&["print", &target]).is_err() {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// 写一个只有 root 能改的文件，换上去的过程中旧的一直可用。
    fn put(path: &Path, data: &[u8], mode: u32) -> io::Result<()> {
        let tmp = path.with_extension("tmp");
        let _ = fs::remove_file(&tmp);
        let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(mode).open(&tmp)?;
        f.write_all(data)?;
        f.set_permissions(fs::Permissions::from_mode(mode))?; // 不受 umask 影响
        f.sync_all()?;
        fs::rename(tmp, path)
    }
    fn config(name: &str, args: &[String]) -> String {
        let text = |s: &str| s.replace('&', "&amp;").replace('<', "&lt;");
        let args: String = [EXE.to_string()].iter().chain(args).map(|a| format!("<string>{}</string>", text(a))).collect();
        // ProcessType 和 LegacyTimers：不让系统为了省电推迟计时器，那会使延迟忽高忽低。没有流量时本来就不醒来。
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
<key>Label</key><string>{}</string>
<key>AssociatedBundleIdentifiers</key><string>{APP}</string>
<key>ProgramArguments</key><array>{args}</array>
<key>RunAtLoad</key><true/>
<key>KeepAlive</key><true/>
<key>ThrottleInterval</key><integer>1</integer>
<key>ProcessType</key><string>Interactive</string>
<key>LegacyTimers</key><true/>
<key>SoftResourceLimits</key><dict><key>NumberOfFiles</key><integer>65536</integer></dict>
<key>HardResourceLimits</key><dict><key>NumberOfFiles</key><integer>65536</integer></dict>
</dict>
</plist>
"#,
            label(name)
        )
    }

    /// 把程序复制到只有 root 能改的地方，登记为开机启动的服务，并立即启动。已经装过的会换成这个版本。
    pub fn install(name: &str, args: &[String]) -> Result<PathBuf, String> {
        let io = |e: io::Error| match e.kind() {
            io::ErrorKind::PermissionDenied => "没有权限，请用 sudo 运行".to_string(),
            _ => format!("安装服务失败：{e}"),
        };
        // 读出来再写，不用系统的复制：那会连同“从网上下载”的记号一起复制，系统就不让它运行。
        let me = std::env::current_exe().and_then(fs::canonicalize).map_err(io)?;
        let data = fs::read(&me).map_err(io)?;
        fs::create_dir_all(DIR).map_err(io)?;
        if me != Path::new(EXE) {
            put(EXE.as_ref(), &data, 0o755).map_err(io)?;
        }
        fs::create_dir_all(log(name).parent().expect("有上级目录")).map_err(io)?;
        put(&plist(name), config(name, args).as_bytes(), 0o644).map_err(io)?;
        halt(name);
        let target = format!("system/{}", label(name));
        let _ = launchctl(&["enable", &target]); // 可能在系统设置里被关掉过
        let path = plist(name);
        let mut done = Ok(());
        // 刚停下的服务，launchd 还要一小会儿才收拾完。
        for _ in 0..20 {
            done = launchctl(&["bootstrap", "system", &path.to_string_lossy()]);
            if done.is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        done.map_err(|e| format!("启动服务失败：{e}"))?;
        // 防火墙开着时，没有它也能经打洞连上，只是别人不能直接找来。
        let _ = Command::new("/usr/libexec/ApplicationFirewall/socketfilterfw").args(["--add", EXE, "--unblockapp", EXE]).output();
        if fs::symlink_metadata(LINK).is_err() {
            let _ = fs::create_dir_all("/usr/local/bin").and_then(|()| symlink(EXE, LINK));
        }
        Ok(EXE.into())
    }

    pub fn remove(name: &str) -> Result<(), String> {
        halt(name);
        match fs::remove_file(plist(name)) {
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => return Err("没有权限，请用 sudo 运行".into()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Err("没有安装这个服务".into()),
            r => r.map_err(|e| format!("删除服务失败：{e}"))?,
        }
        // 别的角色可能还在用同一个程序。
        if !["wwg", "wwg-ctl", "wwg-relay"].iter().any(|n| plist(n).exists()) {
            let _ = Command::new("/usr/libexec/ApplicationFirewall/socketfilterfw").args(["--remove", EXE]).output();
            let _ = fs::remove_file(EXE);
            if fs::read_link(LINK).is_ok_and(|to| to == Path::new(EXE)) {
                let _ = fs::remove_file(LINK);
            }
        }
        Ok(())
    }

    /// 由 launchd 启动时调用。它不收日志，要自己写进文件。
    pub fn run(name: &str, _: &Path, work: impl Fn() -> Result<(), String>) -> Result<(), String> {
        let _ = log_to(&log(name));
        work()
    }
    fn log_to(path: &Path) -> io::Result<()> {
        if path.metadata().is_ok_and(|m| m.len() > 1 << 20) {
            fs::rename(path, path.with_extension("old.log"))?;
        }
        let f = fs::OpenOptions::new().create(true).append(true).mode(0o640).open(path)?;
        // 安全性：两个描述符都有效；换掉之后标准错误一直打开。
        unsafe { libc::dup2(f.as_raw_fd(), 2) };
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn the_system_accepts_the_configuration() {
            let p = std::env::temp_dir().join(format!("wwg-{}.plist", std::process::id()));
            put(&p, config("wwg-ctl", &["ctl".into(), "--state=/a & <b>".into()]).as_bytes(), 0o644).unwrap();
            let o = Command::new("plutil").args(["-convert", "json", "-o", "-"]).arg(&p).output().unwrap();
            let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap_or_else(|_| panic!("{o:?}"));
            assert_eq!((&v["Label"], &v["ProgramArguments"][2]), (&"io.github.neet-nxo.wwg.ctl".into(), &"--state=/a & <b>".into()));
            fs::remove_file(p).unwrap();
        }
    }
}

/// 向 Windows 服务管理器登记，并在它之下运行。
#[cfg(windows)]
pub mod windows {
    use super::{stop, stopping};
    use crate::win;
    use std::ffi::OsString;
    use std::io;
    use std::os::windows::io::IntoRawHandle;
    use std::path::{Path, PathBuf};
    use std::sync::OnceLock;
    use std::time::{Duration, Instant};
    use windows_service::service::*;
    use windows_service::service_control_handler::{ServiceControlHandlerResult, register};
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
    use windows_service::{Error, define_windows_service, service_dispatcher};
    use windows_sys::Win32::System::Console::{STD_ERROR_HANDLE, SetStdHandle};

    /// 服务名、日志所在的目录、服务的主体。
    struct Job {
        name: String,
        state: PathBuf,
        work: Box<dyn Fn() -> Result<(), String> + Send + Sync>,
    }
    static JOB: OnceLock<Job> = OnceLock::new();

    define_windows_service!(entry, main);

    /// 由服务管理器启动时调用；服务结束后返回。
    pub fn run(name: &str, state: &Path, work: impl Fn() -> Result<(), String> + Send + Sync + 'static) -> Result<(), String> {
        let _ = JOB.set(Job { name: name.into(), state: state.into(), work: Box::new(work) });
        service_dispatcher::start(name, entry).map_err(|e| format!("只能由服务管理器启动：{}", why(e)))
    }

    fn main(_: Vec<OsString>) {
        let job = JOB.get().expect("先设好再启动");
        let Ok(status) = register(&job.name, |c| match c {
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            ServiceControl::Stop | ServiceControl::Shutdown => {
                stop();
                ServiceControlHandlerResult::NoError
            }
            _ => ServiceControlHandlerResult::NotImplemented,
        }) else {
            return;
        };
        let tell = |state, exit| {
            let _ = status.set_service_status(ServiceStatus {
                service_type: ServiceType::OWN_PROCESS,
                current_state: state,
                controls_accepted: if state == ServiceState::Running {
                    ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
                } else {
                    ServiceControlAccept::empty()
                },
                exit_code: exit,
                checkpoint: 0,
                wait_hint: Duration::ZERO,
                process_id: None,
            });
        };
        tell(ServiceState::Running, ServiceExitCode::NO_ERROR);
        let _ = log_to(&job.state);
        let done = (job.work)();
        if let Err(e) = &done {
            eprintln!("{e}");
        }
        // 出错时报告失败，服务管理器会按安装时的设定重新启动。
        let ok = done.is_ok() || stopping();
        tell(ServiceState::Stopped, if ok { ServiceExitCode::NO_ERROR } else { ServiceExitCode::ServiceSpecific(1) });
    }

    /// 服务没有控制台，把标准错误接到日志文件。
    fn log_to(state: &Path) -> io::Result<()> {
        let path = crate::files::Dir::open(state)?.0.join("log.txt");
        if path.metadata().is_ok_and(|m| m.len() > 1 << 20) {
            std::fs::rename(&path, path.with_extension("old.txt"))?;
        }
        let f = std::fs::OpenOptions::new().create(true).append(true).open(path)?;
        // 安全性：句柄有效，并且从此一直打开。
        unsafe { SetStdHandle(STD_ERROR_HANDLE, f.into_raw_handle()) };
        Ok(())
    }

    fn why(e: Error) -> String {
        match e {
            Error::Winapi(e) if e.kind() == io::ErrorKind::PermissionDenied => "没有权限，请用管理员身份运行".into(),
            Error::Winapi(e) => e.to_string(),
            e => e.to_string(),
        }
    }

    /// 停止服务并等它结束。
    fn halt(s: &Service) -> Result<(), Error> {
        if s.query_status()?.current_state == ServiceState::Stopped {
            return Ok(());
        }
        s.stop()?;
        let end = Instant::now() + Duration::from_secs(20);
        while s.query_status()?.current_state != ServiceState::Stopped && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(100));
        }
        Ok(())
    }

    /// 把程序复制到 Program Files 并登记为开机启动的服务。
    /// 服务以系统身份运行，留在普通用户可写的目录里，就等于让任何程序都能替换它。
    /// 每种角色各放一份：正在运行的程序换不掉，合用一份就要把几个服务都停下。
    pub fn install(name: &str, args: &[String]) -> Result<PathBuf, String> {
        let sys = |e: Error| format!("安装服务失败：{}", why(e));
        let m = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE).map_err(sys)?;
        let access = ServiceAccess::QUERY_STATUS | ServiceAccess::CHANGE_CONFIG | ServiceAccess::START | ServiceAccess::STOP;
        let old = m.open_service(name, access).ok();
        if let Some(s) = &old {
            halt(s).map_err(sys)?;
        }
        let io = |e: io::Error| format!("复制程序失败：{e}");
        let from = std::env::current_exe().map_err(io)?;
        let dir = win::program_files().map_err(io)?.join("WWG");
        let exe = dir.join(format!("{name}.exe"));
        if from != exe {
            std::fs::create_dir_all(&dir).map_err(io)?;
            std::fs::copy(&from, &exe).map_err(io)?;
            let dll = from.with_file_name("wintun.dll");
            if dll.exists() {
                std::fs::copy(dll, dir.join("wintun.dll")).map_err(io)?;
            }
        }
        let info = ServiceInfo {
            name: name.into(),
            display_name: format!("WWG（{name}）").into(),
            service_type: ServiceType::OWN_PROCESS,
            start_type: ServiceStartType::AutoStart,
            error_control: ServiceErrorControl::Normal,
            executable_path: exe.clone(),
            launch_arguments: args.iter().map(OsString::from).collect(),
            dependencies: ["Nsi", "Tcpip"].map(|x| ServiceDependency::Service(x.into())).to_vec(),
            account_name: None,
            account_password: None,
        };
        let s = match old {
            Some(s) => s.change_config(&info).map(|_| s),
            None => m.create_service(&info, access),
        }
        .map_err(sys)?;
        s.set_description("WWG 组网").map_err(sys)?;
        s.update_failure_actions(ServiceFailureActions {
            reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(3600)),
            reboot_msg: None,
            command: None,
            actions: Some([1, 5, 30].map(|x| ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(x) }).to_vec()),
        })
        .map_err(sys)?;
        s.set_failure_actions_on_non_crash_failures(true).map_err(sys)?;
        s.start::<&str>(&[]).map_err(sys)?;
        Ok(exe)
    }

    pub fn remove(name: &str) -> Result<(), String> {
        let sys = |e: Error| format!("删除服务失败：{}", why(e));
        let m = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).map_err(sys)?;
        let s = m.open_service(name, ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE).map_err(sys)?;
        halt(&s).map_err(sys)?;
        s.delete().map_err(sys)
    }
}
