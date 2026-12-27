//! 本机网络变化的通知。
use super::netlink::{Netlink, PROTO, find};
use std::io;

// linux/rtnetlink.h 和 linux/fib_rules.h；组的编号从 1 数起。
const RTNLGRP_IPV4_RULE: u32 = 8;
const RTNLGRP_IPV6_RULE: u32 = 19;
const FRA_PROTOCOL: u16 = 21;

/// 本机的地址或默认路由变了、本程序的路由规则被删了，就调用 f，一直到进程结束。可能多报，调用者自己比较。
pub fn on_change(f: impl Fn() + Send + 'static) -> io::Result<()> {
    let groups = libc::RTMGRP_IPV4_IFADDR | libc::RTMGRP_IPV6_IFADDR | libc::RTMGRP_IPV4_ROUTE | libc::RTMGRP_IPV6_ROUTE;
    let rules = 1 << (RTNLGRP_IPV4_RULE - 1) | 1 << (RTNLGRP_IPV6_RULE - 1);
    let mut nl = Netlink::open(libc::NETLINK_ROUTE, groups as u32 | rules)?;
    std::thread::Builder::new().name("monitor".into()).stack_size(64 << 10).spawn(move || {
        let mut buf = vec![0; 32 << 10];
        loop {
            let mut hit = false;
            match nl.recv(&mut buf, |_, kind, body| hit |= matters(kind, body)) {
                Ok(()) => {}
                // 通知太多，丢了一些
                Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => hit = true,
                Err(_) => return,
            }
            if hit {
                f();
            }
        }
    })?;
    Ok(())
}

/// 地址变化都算。路由只看默认路由（不是本程序自己写的），以及内核为直连网段加的：先加地址后启用网卡时，只有它会通知。
fn matters(kind: u16, body: &[u8]) -> bool {
    match kind {
        libc::RTM_NEWADDR | libc::RTM_DELADDR => true,
        // rtmsg：族、目的前缀长度、源前缀长度、TOS、表、来源……
        libc::RTM_NEWROUTE | libc::RTM_DELROUTE => match (body.get(1), body.get(4), body.get(5)) {
            (Some(0), _, Some(proto)) => *proto != PROTO,
            (_, Some(&libc::RT_TABLE_MAIN), Some(&libc::RTPROT_KERNEL)) => true,
            _ => false,
        },
        // systemd-networkd 启动时会删掉不是它配置的规则。fib_rule_hdr 有 12 字节，后面是属性。
        libc::RTM_DELRULE => find(body.get(12..).unwrap_or(&[]), FRA_PROTOCOL) == Some(&[PROTO]),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::Duration;

    #[test]
    fn only_addresses_and_default_routes() {
        let route = |bits, proto| [2, bits, 0, 0, 254, proto, 0, 0];
        assert!(matters(libc::RTM_NEWADDR, &[]));
        assert!(matters(libc::RTM_DELROUTE, &route(0, 3)));
        assert!(!matters(libc::RTM_NEWROUTE, &route(24, 3)));
        assert!(matters(libc::RTM_NEWROUTE, &route(24, 2)));
        assert!(!matters(libc::RTM_NEWROUTE, &route(0, PROTO)));
        assert!(!matters(libc::RTM_NEWLINK, &route(0, 3)));
    }
    #[test]
    fn and_our_own_rules() {
        let rule = |proto| [&[0; 12][..], &[5, 0, FRA_PROTOCOL as u8, 0, proto, 0, 0, 0]].concat();
        assert!(matters(libc::RTM_DELRULE, &rule(PROTO)));
        assert!(!matters(libc::RTM_DELRULE, &rule(2)) && !matters(libc::RTM_NEWRULE, &rule(PROTO)));
    }

    /// 需要 root；没有权限时跳过。
    #[test]
    fn hears_a_new_address() {
        let ip = |op: &str| std::process::Command::new("ip").args(["addr", op, "192.0.2.77/32", "dev", "lo"]).output().is_ok_and(|o| o.status.success());
        let (tx, rx) = mpsc::channel();
        on_change(move || _ = tx.send(())).unwrap();
        if !ip("add") {
            return eprintln!("没有权限，跳过");
        }
        let heard = rx.recv_timeout(Duration::from_secs(5));
        assert!(ip("del"));
        heard.unwrap();
    }
}
