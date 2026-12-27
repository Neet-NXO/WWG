//! 用到的系统接口。
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

fn check(r: i32) -> io::Result<i32> {
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(r) }
}

/// 进入 `ip netns` 建立的命名空间，也可以给出 `/proc/进程号/ns/net` 这样的完整路径。只影响当前线程。
pub fn enter_netns(name: &str) -> io::Result<()> {
    let f = File::open(std::path::Path::new("/run/netns").join(name))?;
    // 安全性：描述符有效；setns 不涉及本进程的内存。
    check(unsafe { libc::setns(f.as_raw_fd(), libc::CLONE_NEWNET) }).map(drop)
}

/// 打开当前命名空间里的三层虚拟网卡，没有就建一个，程序退出时消失。不带附加头，因此大包由内核先切成 MTU 大小。
pub fn open_tun(name: &str) -> io::Result<File> {
    let f = File::options().read(true).write(true).open("/dev/net/tun")?;
    // 安全性：ifreq 全零是合法内容。
    let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
    if name.is_empty() || name.len() >= req.ifr_name.len() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "网卡名须为 1 到 15 字节"));
    }
    for (d, s) in req.ifr_name.iter_mut().zip(name.bytes()) {
        *d = s as libc::c_char;
    }
    req.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI) as i16;
    // 安全性：TUNSETIFF 读写一个 ifreq，指针在调用期间有效。
    check(unsafe { libc::ioctl(f.as_raw_fd(), libc::TUNSETIFF, &raw mut req) })?;
    Ok(f)
}

/// 从 /proc/…/net/dev 里读出内核发往网卡时丢掉的包数。认不出时为空。
pub fn tx_dropped(mut counters: &File, dev: &str) -> Option<u64> {
    let mut text = String::new();
    counters.seek(SeekFrom::Start(0)).ok()?;
    counters.read_to_string(&mut text).ok()?;
    let line = text.lines().find_map(|l| l.trim_start().strip_prefix(dev)?.strip_prefix(':'))?;
    // 先是 8 项接收计数，发送的第四项是丢弃。
    line.split_ascii_whitespace().nth(11)?.parse().ok()
}

/// 把线程定时误差从默认 50 µs 降到 1 µs。
pub fn precise_timers() {
    // 安全性：只改本线程的定时精度。
    unsafe { libc::prctl(libc::PR_SET_TIMERSLACK, 1000 as libc::c_ulong) };
}

/// 只在这些核心上运行；之后新建的线程也一样。
pub fn pin(cpus: &[usize]) -> io::Result<()> {
    // 安全性：cpu_set_t 全零是空集；编号先检查过，不会写到集合之外。
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        for &c in cpus {
            if c >= libc::CPU_SETSIZE as usize {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "核心编号过大"));
            }
            libc::CPU_SET(c, &mut set);
        }
        check(libc::sched_setaffinity(0, size_of_val(&set), &set)).map(drop)
    }
}

/// 把 SIGINT 和 SIGTERM 改为从描述符读取。要在建立其他线程之前调用。
pub fn signals() -> io::Result<OwnedFd> {
    // 安全性：信号集由 sigemptyset 初始化；signalfd 返回的描述符只由这里拥有。
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGINT);
        libc::sigaddset(&mut set, libc::SIGTERM);
        check(libc::sigprocmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()))?;
        Ok(OwnedFd::from_raw_fd(check(libc::signalfd(-1, &set, libc::SFD_CLOEXEC))?))
    }
}

/// 一直等到其中某个描述符可读或对方关闭；负数的描述符不等。
pub fn wait_readable(fds: [i32; 2]) -> [bool; 2] {
    let mut p = fds.map(|fd| libc::pollfd { fd, events: libc::POLLIN, revents: 0 });
    // 安全性：数组在调用期间有效，长度正确。
    unsafe { libc::poll(p.as_mut_ptr(), 2, -1) };
    p.map(|p| p.revents != 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn counters_are_read_afresh() {
        let path = std::env::temp_dir().join(format!("wwg-sim-dev{}", std::process::id()));
        let write = |n| {
            let text =
                format!("Inter-| Receive | Transmit\n face |bytes\n lk01: 1 1 1 1 1 1 1 1 1 1 1 99 1 1 1 1\n  lk0: 0 1 2 3 4 5 6 7 8 9 10 {n} 12 13 14 15\n");
            std::fs::write(&path, text).unwrap();
        };
        write(11);
        let f = File::open(&path).unwrap();
        assert_eq!([tx_dropped(&f, "lk0"), tx_dropped(&f, "lk"), tx_dropped(&f, "lk01")], [Some(11), None, Some(99)]);
        write(123456);
        assert_eq!(tx_dropped(&f, "lk0"), Some(123456));
        std::fs::write(&path, " lk0: 1 2\n").unwrap();
        assert_eq!(tx_dropped(&f, "lk0"), None);
        std::fs::remove_file(&path).unwrap();
    }
}
