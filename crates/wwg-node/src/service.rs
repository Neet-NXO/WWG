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
            launch_arguments: ["service", "run"].map(OsString::from).into_iter().chain(args.iter().map(OsString::from)).collect(),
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
