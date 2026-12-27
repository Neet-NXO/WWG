//! 安卓应用与节点之间的接口。
//!
//! 应用在一个线程里调用 `Core.run`，直到节点停下才返回。节点要系统做的事（建网卡、让套接字绕开隧道、
//! 用原来的网络解析域名）经 `Host` 回到应用去做；界面要的一切走节点的本地命令接口，不经过这里。
#![cfg(target_os = "android")]
use jni::errors::ThrowRuntimeExAndDefault;
use jni::objects::{JClass, JObject, JString};
use jni::refs::Global;
use jni::{Env, EnvUnowned, JValue, JavaVM, jni_sig, jni_str};
use serde_json::json;
use std::io::{self, BufRead, BufReader};
use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, Once, PoisonError};
use wwg_base::Prefix;
use wwg_node::client::{App, Handle, Node, Options, System};
use wwg_tun::{NetConf, Plan, Tun, addresses};

/// 正在运行的节点；同时只有一个。
#[derive(Default)]
struct Running {
    phone: Option<Arc<Phone>>,
    /// 节点建好之前为空：建的时候已经要用 phone。
    handle: Option<Handle>,
    /// 要求停下；可能在建好之前就要求。
    stop: bool,
}
static NOW: Mutex<Running> = Mutex::new(Running { phone: None, handle: None, stop: false });

fn hold<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// 应用那一边，方法见 `Core.kt` 里的 `Host`。
struct Phone {
    host: Global<JObject<'static>>,
    /// 现在的网卡是照什么建的。
    last: Mutex<Option<Plan>>,
}
impl Phone {
    /// 可以在任何线程上调用；没有接入虚拟机的线程先接入，结束时自动断开。
    fn ask<T>(&self, f: impl FnOnce(&mut Env<'_>, &JObject<'static>) -> jni::errors::Result<T>) -> io::Result<T> {
        let vm = JavaVM::singleton().map_err(io::Error::other)?;
        vm.attach_current_thread(|env| f(env, self.host.as_ref())).map_err(|e| io::Error::other(format!("安卓系统没有照办：{e}")))
    }
    fn protect(&self, fd: RawFd) -> bool {
        self.ask(|env, host| env.call_method(host, jni_str!("protect"), jni_sig!((fd: jint) -> jboolean), &[JValue::Int(fd)])?.z()).unwrap_or(false)
    }
    /// 几个地址，每行一个；链路本地的地址后面有网卡编号，例如 `fe80::1%12`。
    fn addrs(&self, port: u16, f: impl FnOnce(&mut Env<'_>, &JObject<'static>) -> jni::errors::Result<String>) -> Vec<SocketAddr> {
        let one = |l: &str| match l.split_once('%') {
            Some((a, card)) => Some(SocketAddrV6::new(a.parse::<Ipv6Addr>().ok()?, port, 0, card.parse().ok()?).into()),
            None => Some((l.parse::<IpAddr>().ok()?, port).into()),
        };
        self.ask(f).unwrap_or_default().lines().filter_map(one).collect()
    }
}

/// 节点只收一个函数指针，所以从全局变量里找现在的应用。
fn protect(fd: RawFd) -> bool {
    let phone = hold(&NOW).phone.clone();
    phone.is_some_and(|p| p.protect(fd))
}

impl System for Phone {
    fn apply(&self, conf: &NetConf) -> io::Result<Option<Tun>> {
        // 隧道自己的网卡也在里面，凭地址认出来。
        let (own, near): (Vec<_>, Vec<_>) = addresses().into_iter().partition(|x| conf.addrs.iter().any(|a| a.addr == x.1));
        let near: Vec<Prefix> = near.into_iter().map(|x| Prefix::new(x.1, x.2)).collect();
        let servers: Vec<IpAddr> = self.dns().iter().map(SocketAddr::ip).collect();
        let (plan, cannot) = Plan::new(conf, &near, &servers);
        let cannot = if cannot.is_empty() { Ok(None) } else { Err(io::Error::new(io::ErrorKind::Unsupported, cannot.join("；"))) };
        let mut last = hold(&self.last);
        // 节点暂时不要网卡时会自己关掉它，所以还要看它在不在。
        if last.as_ref() == Some(&plan) && (conf.addrs.is_empty() || !own.is_empty()) {
            return cannot;
        }
        *last = None;
        let list = |x: &[Prefix]| x.iter().map(Prefix::to_string).collect::<Vec<_>>();
        let text = json!({
            "addrs": list(&plan.addrs), "routes": list(&plan.routes), "dns": plan.dns, "search": plan.search,
            "mtu": plan.mtu, "v4": plan.open[0], "v6": plan.open[1],
        });
        let fd = self.ask(|env, host| {
            let text = env.new_string(text.to_string())?;
            env.call_method(host, jni_str!("establish"), jni_sig!((plan: JString) -> jint), &[JValue::Object(&text)])?.i()
        })?;
        if fd < 0 {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "系统没有准许建立 VPN，可能是别的 VPN 应用正在使用"));
        }
        // 旧的由节点关闭。先建新的再关旧的，系统会无缝换过去。
        let tun = Tun::from_fd(fd, plan.mtu)?;
        *last = Some(plan);
        Ok(Some(tun))
    }
    fn resolve(&self, host: &str, port: u16) -> Vec<SocketAddr> {
        self.addrs(port, |env, app| {
            let name = env.new_string(host)?;
            let r = env.call_method(app, jni_str!("resolve"), jni_sig!((host: JString) -> JString), &[JValue::Object(&name)])?.l()?;
            env.cast_local::<JString>(r)?.try_to_string(env)
        })
    }
    fn dns(&self) -> Vec<SocketAddr> {
        self.addrs(53, |env, app| {
            let r = env.call_method(app, jni_str!("dns"), jni_sig!(() -> JString), &[])?.l()?;
            env.cast_local::<JString>(r)?.try_to_string(env)
        })
    }
}

fn kernel() -> String {
    // 安全性：utsname 全是字节数组，全零有效；成功后 release 以零结尾。
    unsafe {
        let mut u: libc::utsname = std::mem::zeroed();
        if libc::uname(&mut u) != 0 {
            return String::new();
        }
        std::ffi::CStr::from_ptr(u.release.as_ptr()).to_string_lossy().into_owned()
    }
}

/// 应用的标准错误没有人看，转到系统日志里。
fn log_to_system() {
    #[link(name = "log")]
    unsafe extern "C" {
        fn __android_log_write(level: i32, tag: *const libc::c_char, text: *const libc::c_char) -> i32;
    }
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let mut ends = [0; 2];
        // 安全性：ends 放得下两个描述符；成功后归这里所有，写的一端复制到标准错误之后关闭。
        let from = unsafe {
            if libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) != 0 {
                return;
            }
            let (from, to) = (OwnedFd::from_raw_fd(ends[0]), OwnedFd::from_raw_fd(ends[1]));
            libc::dup2(to.as_raw_fd(), libc::STDERR_FILENO);
            from
        };
        let _ = std::thread::Builder::new().name("log".into()).stack_size(64 << 10).spawn(move || {
            for line in BufReader::new(std::fs::File::from(from)).split(b'\n').map_while(Result::ok) {
                let Ok(text) = std::ffi::CString::new(line) else { continue };
                // 安全性：两段文字都以零结尾；4 是 ANDROID_LOG_INFO。
                unsafe { __android_log_write(4, c"wwg".as_ptr(), text.as_ptr()) };
            }
        });
    });
}

/// 运行节点，直到它停下。返回失败的原因，正常停下时为空。
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_neetnxo_wwg_Core_run<'a>(
    mut env: EnvUnowned<'a>,
    _: JClass<'a>,
    host: JObject<'a>,
    dir: JString<'a>,
    name: JString<'a>,
    os: JString<'a>,
) -> JString<'a> {
    env.with_env(|env| -> jni::errors::Result<_> {
        log_to_system();
        let [dir, name, os] = [&dir, &name, &os].map(|s| s.try_to_string(env));
        let phone = Arc::new(Phone { host: env.new_global_ref(host)?, last: Default::default() });
        let app = App { system: phone.clone(), protect: Some(protect), name: name?, os: os?, kernel: kernel() };
        let state = PathBuf::from(dir?);
        *hold(&NOW) = Running { phone: Some(phone), ..Default::default() };
        let r = Node::new(Options { socket: state.join("sock"), state, headless: false, app: Some(app) }).and_then(|n| {
            hold(&NOW).handle = Some(n.handle());
            n.run(|| hold(&NOW).stop)
        });
        *hold(&NOW) = Running::default();
        env.new_string(r.err().map(|e| e.to_string()).unwrap_or_default())
    })
    .resolve::<ThrowRuntimeExAndDefault>()
}

/// 底层的网络变了：换了 Wi-Fi、地址或 DNS 服务器。
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_neetnxo_wwg_Core_changed(_: EnvUnowned<'_>, _: JClass<'_>) {
    if let Some(h) = &hold(&NOW).handle {
        h.network_changed();
    }
}

/// 请节点停下；`run` 随后返回。没有在运行时什么也不做。
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_neetnxo_wwg_Core_stop(_: EnvUnowned<'_>, _: JClass<'_>) {
    let mut now = hold(&NOW);
    now.stop = now.phone.is_some();
    if let Some(h) = &now.handle {
        h.wake();
    }
}
