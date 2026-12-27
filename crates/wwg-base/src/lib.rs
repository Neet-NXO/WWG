//! 各模块共用的基础类型：包缓冲、时钟、随机数、网段。
mod buf;
mod prefix;
mod rng;

pub use buf::*;
pub use prefix::{NOT_PUBLIC, Prefix, is_public};
pub use rng::*;

use std::sync::OnceLock;
use std::time::Instant;

/// 手机上用小表：iOS 的网络扩展总共只能用 50 MB 内存。桌面上可用 `--features small` 验证。
pub const SMALL: bool = cfg!(any(feature = "small", target_os = "ios", target_os = "android"));

/// 可以等待的系统对象：Unix 上是文件描述符，Windows 上是事件句柄。
#[cfg(unix)]
pub type Watch = std::os::fd::RawFd;
#[cfg(windows)]
pub type Watch = isize;

/// 单调时钟，秒。从 1000 开始，因此 0 可以用来表示“没有”。
pub fn now() -> f64 {
    static START: OnceLock<Instant> = OnceLock::new();
    1000.0 + START.get_or_init(Instant::now).elapsed().as_secs_f64()
}

/// 开机以来一共休眠了多久，秒。`now` 不计休眠的时间；Windows 上它计，所以总是 0。
pub fn asleep() -> f64 {
    #[cfg(unix)]
    {
        #[cfg(target_vendor = "apple")]
        const PAIR: [libc::clockid_t; 2] = [libc::CLOCK_MONOTONIC_RAW, libc::CLOCK_UPTIME_RAW];
        #[cfg(not(target_vendor = "apple"))]
        const PAIR: [libc::clockid_t; 2] = [libc::CLOCK_BOOTTIME, libc::CLOCK_MONOTONIC];
        let [all, awake] = PAIR.map(|id| {
            let mut t = libc::timespec { tv_sec: 0, tv_nsec: 0 };
            // 安全性：只写入 t。
            unsafe { libc::clock_gettime(id, &mut t) };
            t.tv_sec as f64 + t.tv_nsec as f64 * 1e-9
        });
        all - awake
    }
    #[cfg(windows)]
    0.0
}

/// 墙上时间，Unix 毫秒。
pub fn unix_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

/// 预取即将写入的一段内存。目标缓冲多半已不在高速缓存里，提前取来，写入时就不必停下等。
#[inline]
pub fn prefetch_write(p: *const u8, len: usize) {
    for i in (0..len).step_by(64) {
        // 安全性：预取只是提示，地址无效也不会引发异常。
        #[cfg(target_arch = "x86_64")]
        unsafe {
            use std::arch::x86_64::*;
            _mm_prefetch::<_MM_HINT_ET0>(p.wrapping_add(i).cast());
        }
        #[cfg(target_arch = "aarch64")]
        unsafe {
            std::arch::asm!("prfm pstl1keep, [{}]", in(reg) p.wrapping_add(i), options(nostack, preserves_flags));
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        let _ = (p, i);
    }
}

/// 还原只写了低 bits 位的编号：取与 near 最接近的一个。
pub fn expand(near: u64, low: u64, bits: u32) -> u64 {
    let size = 1u64 << bits;
    let x = near & !(size - 1) | low & (size - 1);
    if x + size / 2 < near {
        x + size
    } else if x > near + size / 2 && x >= size {
        x - size
    } else {
        x
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn expand_picks_nearest() {
        for near in [0u64, 5, 1 << 23, (1 << 24) - 1, 1 << 24, (7 << 24) + 100, (1 << 39) + 3] {
            for d in [-1000i64, -1, 0, 1, 1000, 1 << 22] {
                let Some(x) = near.checked_add_signed(d) else { continue };
                assert_eq!(expand(near, x & 0xff_ffff, 24), x, "{near} {d}");
            }
        }
    }
}
