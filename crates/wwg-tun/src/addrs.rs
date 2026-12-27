//! 本机的地址。
use std::ffi::CStr;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// 逐个列出已启用网卡的名字、地址、前缀长度。
fn each(mut f: impl FnMut(&CStr, IpAddr, u8)) {
    let mut head = std::ptr::null_mut();
    // 安全性：getifaddrs 成功后给出一条以空指针结尾的链表，用完由 freeifaddrs 释放；地址结构按 sa_family 解释。
    // 苹果系统会截去掩码末尾的零，只有结构开头那个字节所说的长度以内可以读。
    unsafe {
        if libc::getifaddrs(&mut head) != 0 {
            return;
        }
        let mut p = head;
        while let Some(i) = p.as_ref() {
            p = i.ifa_next;
            if i.ifa_addr.is_null() || i.ifa_flags as i32 & libc::IFF_UP == 0 {
                continue;
            }
            // 点对点网卡可能没有掩码。
            let ones = |at: usize, n: usize| -> u8 {
                let m = i.ifa_netmask.cast::<u8>();
                if m.is_null() {
                    return 8 * n as u8;
                }
                let end = if cfg!(target_vendor = "apple") { *m as usize } else { usize::MAX };
                (at..at + n).take_while(|&k| k < end).map(|k| (*m.add(k)).count_ones() as u8).sum()
            };
            let (ip, len): (IpAddr, u8) = match (*i.ifa_addr).sa_family as i32 {
                libc::AF_INET => {
                    let a = u32::from_be((*i.ifa_addr.cast::<libc::sockaddr_in>()).sin_addr.s_addr);
                    (Ipv4Addr::from(a).into(), ones(std::mem::offset_of!(libc::sockaddr_in, sin_addr), 4))
                }
                libc::AF_INET6 => {
                    let a = (*i.ifa_addr.cast::<libc::sockaddr_in6>()).sin6_addr.s6_addr;
                    (Ipv6Addr::from(a).into(), ones(std::mem::offset_of!(libc::sockaddr_in6, sin6_addr), 16))
                }
                _ => continue,
            };
            f(CStr::from_ptr(i.ifa_name), ip, len);
        }
        libc::freeifaddrs(head);
    }
}

/// 各网卡的名字、地址和直连网段的前缀长度，不含回环、链路本地地址和没启用的网卡。
pub fn addresses() -> Vec<(String, IpAddr, u8)> {
    let mut out = vec![];
    each(|name, ip, len| {
        let local = match ip {
            IpAddr::V4(a) => a.is_link_local(),
            IpAddr::V6(a) => a.is_unicast_link_local(),
        };
        if !local && !ip.is_loopback() {
            out.push((name.to_string_lossy().into_owned(), ip, len));
        }
    });
    out
}

/// 除 except 以外各网卡直连的网段，也有只含一个地址的；不含回环。
#[cfg(target_os = "linux")]
pub fn networks(except: &str) -> Vec<wwg_base::Prefix> {
    let mut out = vec![];
    each(|name, ip, len| {
        let net = wwg_base::Prefix::new(ip, len);
        if name.to_bytes() != except.as_bytes() && !net.is_default() && !ip.is_loopback() {
            out.push(net);
        }
    });
    out.sort_unstable();
    out.dedup();
    out
}
