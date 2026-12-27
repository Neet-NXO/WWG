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
#[cfg(not(target_os = "linux"))]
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
#[cfg(not(target_os = "linux"))]
fn system() -> (String, String, String) {
    (std::env::consts::OS.into(), String::new(), String::new())
}
#[cfg(not(target_os = "linux"))]
fn mac(_: &str) -> Mac {
    Mac([0; 6])
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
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
