//! 本机的资料，报告给控制台。
use crate::files::host_name;
use std::net::IpAddr;
use std::sync::OnceLock;
use wwg_control::{Info, Mac};

/// nics 是各网卡的名称、地址和前缀长度。labels、running 由调用者填；其余的运行期间不变，只读一次。
pub fn collect(nics: &[(String, IpAddr, u8)]) -> Info {
    static FIXED: OnceLock<Info> = OnceLock::new();
    let nics = nics.iter().filter(|n| !n.1.is_loopback()).map(|(name, ip, len)| (*ip, *len, mac(name))).collect();
    Info { nics, ..FIXED.get_or_init(fixed).clone() }
}
fn fixed() -> Info {
    let (os, kernel, serial) = system();
    Info { hostname: host_name(), os, kernel, version: env!("CARGO_PKG_VERSION").into(), serial, ..Default::default() }
}

/// 这些可执行文件里，哪些正在运行。
#[cfg(target_os = "linux")]
pub fn running(look: &[String]) -> Vec<String> {
    if look.is_empty() {
        return vec![];
    }
    // 控制台里写的可能是符号链接，/proc 里是最终的位置。
    let real = |p: &String| std::fs::canonicalize(p).ok();
    let mut left: Vec<_> = look.iter().map(|p| (p, real(p))).collect();
    let mut found = vec![];
    for d in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
        if left.is_empty() {
            break;
        }
        if !d.file_name().as_encoded_bytes()[0].is_ascii_digit() {
            continue;
        }
        let Ok(exe) = std::fs::read_link(d.path().join("exe")) else { continue };
        // 升级过而没有重启的程序，后面多出这几个字。
        let text = exe.to_string_lossy();
        let exe = std::path::Path::new(text.strip_suffix(" (deleted)").unwrap_or(&text));
        left.retain(|(p, real)| {
            let hit = real.as_deref() == Some(exe);
            found.extend(hit.then(|| p.to_string()));
            !hit
        });
    }
    found.sort();
    found
}
/// 这些可执行文件里，哪些正在运行。
#[cfg(target_os = "macos")]
pub fn running(look: &[String]) -> Vec<String> {
    use std::collections::BTreeSet;
    use std::os::unix::ffi::OsStrExt;
    if look.is_empty() {
        return vec![];
    }
    let mut pids = vec![0i32; 8192];
    // 安全性：按实际长度传入缓冲区，写入的个数不超过它。
    let n = unsafe { libc::proc_listallpids(pids.as_mut_ptr().cast(), size_of_val(&pids[..]) as i32) };
    let mut path = [0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    let all: BTreeSet<Vec<u8>> = pids[..n.clamp(0, 8192) as usize]
        .iter()
        .filter_map(|&pid| {
            // 安全性：同上。
            let n = unsafe { libc::proc_pidpath(pid, path.as_mut_ptr().cast(), path.len() as u32) };
            (n > 0).then(|| path[..n as usize].to_vec())
        })
        .collect();
    // 控制台里写的可能是符号链接，系统给出的是最终的位置。
    let hit = |p: &&String| std::fs::canonicalize(p).is_ok_and(|p| all.contains(p.as_os_str().as_bytes()));
    let mut found: Vec<String> = look.iter().filter(hit).cloned().collect();
    found.sort();
    found
}
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn running(_: &[String]) -> Vec<String> {
    vec![]
}

#[cfg(target_os = "linux")]
fn read(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_default().trim().into()
}
#[cfg(target_os = "linux")]
fn system() -> (String, String, String) {
    // 序列号只有 root 能读，虚拟机多半没有
    let serial = read("/sys/class/dmi/id/product_serial");
    (release(&read("/etc/os-release")), read("/proc/sys/kernel/osrelease"), serial)
}
/// 发行版的名称和版本。
#[cfg(target_os = "linux")]
fn release(text: &str) -> String {
    let get = |key: &str| text.lines().find_map(|l| l.strip_prefix(key)?.strip_prefix('=')).map(|v| v.trim_matches(['"', '\'']));
    [get("NAME").unwrap_or("Linux"), get("VERSION_ID").unwrap_or_default()].join(" ").trim().into()
}
#[cfg(target_os = "linux")]
fn mac(name: &str) -> Mac {
    read(&format!("/sys/class/net/{name}/address")).parse().unwrap_or(Mac([0; 6]))
}
#[cfg(target_os = "macos")]
fn system() -> (String, String, String) {
    let read = |key: &std::ffi::CStr| {
        let (mut b, mut n) = ([0u8; 128], 127);
        // 安全性：最多写 127 字节，末尾总有一个零。
        let ok = unsafe { libc::sysctlbyname(key.as_ptr(), b.as_mut_ptr().cast(), &mut n, std::ptr::null_mut(), 0) } == 0;
        if ok { std::ffi::CStr::from_bytes_until_nul(&b).map_or(String::new(), |s| s.to_string_lossy().into()) } else { String::new() }
    };
    let o = std::process::Command::new("/usr/sbin/ioreg").args(["-rd1", "-c", "IOPlatformExpertDevice"]).output();
    let text = o.map_or(String::new(), |o| String::from_utf8_lossy(&o.stdout).into());
    let serial = text.lines().find_map(|l| l.trim().strip_prefix("\"IOPlatformSerialNumber\" = ")).unwrap_or("").trim_matches('"');
    (format!("macOS {}", read(c"kern.osproductversion")), read(c"kern.osrelease"), serial.into())
}
#[cfg(target_os = "macos")]
fn mac(name: &str) -> Mac {
    let (mut head, mut out) = (std::ptr::null_mut(), [0; 6]);
    // 安全性：getifaddrs 成功后给出一条以空指针结尾的链表，用完释放；AF_LINK 的地址是 sockaddr_dl，
    // 名称之后是 sdl_alen 字节的网卡地址，都在 sdl_len 以内。
    unsafe {
        if libc::getifaddrs(&mut head) != 0 {
            return Mac(out);
        }
        let mut p = head;
        while let Some(i) = p.as_ref() {
            p = i.ifa_next;
            if i.ifa_addr.is_null() || (*i.ifa_addr).sa_family as i32 != libc::AF_LINK || std::ffi::CStr::from_ptr(i.ifa_name).to_bytes() != name.as_bytes() {
                continue;
            }
            let a = i.ifa_addr.cast::<libc::sockaddr_dl>();
            if (*a).sdl_alen == 6 {
                let at = std::mem::offset_of!(libc::sockaddr_dl, sdl_data) + (*a).sdl_nlen as usize;
                std::ptr::copy_nonoverlapping(a.cast::<u8>().add(at), out.as_mut_ptr(), 6);
            }
        }
        libc::freeifaddrs(head);
    }
    Mac(out)
}
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn system() -> (String, String, String) {
    (std::env::consts::OS.into(), String::new(), String::new())
}
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn mac(_: &str) -> Mac {
    Mac([0; 6])
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod tests {
    use super::*;
    #[cfg(target_os = "macos")]
    #[test]
    fn knows_this_mac() {
        let i = collect(&[("en0".into(), [10, 0, 0, 1].into(), 24), ("none".into(), [10, 0, 0, 2].into(), 24)]);
        assert!(i.os.starts_with("macOS ") && i.os.len() > 8 && i.kernel.contains('.') && !i.serial.is_empty(), "{i:?}");
        assert!(i.nics[0].2 != Mac([0; 6]) && i.nics[1].2 == Mac([0; 6]), "{i:?}");
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn names_the_distribution() {
        assert_eq!(release("PRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\nNAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\n"), "Ubuntu 24.04");
        assert_eq!((release("NAME='Arch Linux'"), release("")), ("Arch Linux".into(), "Linux".into()));
        let i = collect(&[("lo".into(), [127, 0, 0, 1].into(), 8), ("none".into(), [10, 0, 0, 1].into(), 24)]);
        assert!(i.nics == [([10, 0, 0, 1].into(), 24, Mac([0; 6]))] && !i.kernel.is_empty());
    }
    #[test]
    fn finds_running_programs() {
        let me = std::env::current_exe().unwrap();
        let link = std::env::temp_dir().join(format!("wwg-running-{}", std::process::id()));
        std::os::unix::fs::symlink(&me, &link).unwrap();
        let [me, link] = [me, link].map(|p| p.to_str().unwrap().to_string());
        let mut want = vec![me.clone(), link.clone()];
        want.sort();
        // 只存在而没有运行的、不存在的、目录，都不算。
        let look = [&me, &link, "/etc/passwd", "/no/such/file", "/proc"].map(String::from);
        assert_eq!(running(&look), want);
        assert_eq!(running(&[]), Vec::<String>::new());
        std::fs::remove_file(link).unwrap();
    }
}
