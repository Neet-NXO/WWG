//! 包缓冲：固定容量、按 64 字节对齐，用完回到本线程的空闲表，热路径不经过系统分配器。
use std::alloc::Layout;
use std::cell::RefCell;
use std::ops::{Deref, DerefMut};
use std::ptr::NonNull;

const SIZE: usize = 1600;
/// 收包时数据报写在这里：8 字节包头去掉后，长度前缀加包内容正好从第 64 字节开始。
/// 源符号按 64 字节对齐，编码时每次读取都不跨缓存行，乘加快两成多。
pub const RX_AT: usize = 58;

#[repr(C, align(64))]
struct Block([u8; SIZE]);

/// 请系统用 2 MB 的大页存放这段内存：几千个包缓冲分散在几十 MB 里，小页的地址翻译也很费时间。
/// 只是建议；系统不支持时照常使用小页。
fn advise(p: *mut u8, len: usize) {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if len >= SLAB {
        // 安全性：范围在调用者给出的内存之内，起点按 2 MB 对齐；这个建议不改变内容。
        unsafe { libc::madvise(p.cast(), len, libc::MADV_HUGEPAGE) };
    }
    let _ = (p, len);
}

/// 内存整块申请。刚开始用小块，空闲的程序只占一两百 KB；用量上来之后每次 2 MB，配合大页。
const FIRST: usize = 128 << 10;
const SLAB: usize = 2 << 20;

#[derive(Default)]
struct Free {
    /// 空闲的缓冲。后进先出，刚用过的先用，多半还在高速缓存里。
    list: Vec<NonNull<Block>>,
    slabs: Vec<(usize, usize)>, // 起点、大小
    total: usize,
}
thread_local! {
    static FREE: RefCell<Free> = RefCell::new(Free::default());
}

impl Free {
    fn grow(&mut self) {
        let size = if self.total < 8 * FIRST || crate::SMALL { FIRST } else { SLAB };
        let n = size / size_of::<Block>();
        // 安全性：布局非零；整块按自身大小对齐，切出的各块互不重叠；全零是合法内容。
        unsafe {
            let p = std::alloc::alloc_zeroed(Layout::from_size_align(size, size).unwrap());
            assert!(!p.is_null(), "内存不足");
            advise(p, size);
            self.list.extend((0..n).rev().map(|i| NonNull::new_unchecked(p.cast::<Block>().add(i))));
            self.slabs.push((p as usize, size));
        }
        self.total += size;
    }
}

/// 把完全空闲的整块内存还给系统。要扫描整张空闲表，只在程序空闲时调用。
pub fn trim() {
    FREE.with(|f| {
        let f = &mut *f.borrow_mut();
        f.slabs.sort_unstable();
        let find = |slabs: &[(usize, usize)], b: &NonNull<Block>| slabs.partition_point(|s| s.0 <= b.as_ptr() as usize) - 1;
        let mut count = vec![0; f.slabs.len()];
        for b in &f.list {
            count[find(&f.slabs, b)] += 1;
        }
        // 留下一小块，免得马上又要申请。
        let spare = (0..f.slabs.len()).find(|&i| f.slabs[i].1 == FIRST);
        let gone: Vec<bool> = (0..f.slabs.len()).map(|i| Some(i) != spare && count[i] == f.slabs[i].1 / size_of::<Block>()).collect();
        let slabs = std::mem::take(&mut f.slabs);
        f.list.retain(|b| !gone[find(&slabs, b)]);
        f.list.shrink_to_fit();
        for (&(p, size), gone) in slabs.iter().zip(gone) {
            if gone {
                f.total -= size;
                // 安全性：整块都在空闲表里，没有 Buf 指向它，且刚从空闲表里删去。
                unsafe { std::alloc::dealloc(p as *mut u8, Layout::from_size_align(size, size).unwrap()) };
            } else {
                f.slabs.push((p, size));
            }
        }
    });
}

/// 本线程的包缓冲一共占用多少内存。
pub fn pool_bytes() -> usize {
    FREE.with(|f| f.borrow().total)
}

/// 预取再过 ahead 个就会用到的缓冲。
pub fn warm(ahead: usize) {
    FREE.with(|f| {
        let f = f.borrow();
        if let Some(b) = f.list.len().checked_sub(1 + ahead).map(|i| f.list[i]) {
            crate::prefetch_write(b.as_ptr().cast::<u8>().wrapping_add(64), 1472);
        }
    });
}

/// 一个包的存储，用法接近 `Vec<u8>`，但容量固定、按 64 字节对齐。空的 `Buf` 不占内存；丢弃时自动回到空闲表。
#[derive(Default)]
pub struct Buf {
    block: Option<NonNull<Block>>,
    start: u16,
    len: u16,
}
impl Drop for Buf {
    fn drop(&mut self) {
        if let Some(b) = self.block {
            let _ = FREE.try_with(|f| f.borrow_mut().list.push(b));
        }
    }
}

impl Buf {
    pub fn new() -> Self {
        let block = FREE.with(|f| {
            let mut f = f.borrow_mut();
            if f.list.is_empty() {
                f.grow();
            }
            f.list.pop()
        });
        Buf { block, start: 64, len: 0 }
    }
    /// 由一个内层帧做成源符号：前面加两个字节的长度。
    pub fn symbol(frame: &[u8]) -> Self {
        let mut b = Buf::new();
        b.extend_from_slice(&(frame.len() as u16).to_be_bytes());
        b.extend_from_slice(frame);
        b
    }
    // 安全性（以下两个）：每块同一时刻只属于一个 Buf，且从申请起一直有效并已初始化。
    fn raw(&self) -> &[u8; SIZE] {
        unsafe { &self.block.expect("空缓冲").as_ref().0 }
    }
    /// 空的 Buf 在第一次写入时才取内存。
    fn raw_mut(&mut self) -> &mut [u8; SIZE] {
        if self.block.is_none() {
            *self = Buf::new();
        }
        unsafe { &mut self.block.unwrap_unchecked().as_mut().0 }
    }
    /// 没有内容。
    pub fn is_vacant(&self) -> bool {
        self.block.is_none()
    }
    pub fn extend_from_slice(&mut self, x: &[u8]) {
        self.raw_mut(); // 空的先取内存，之后 start 才有意义
        let at = self.start as usize + self.len as usize;
        self.raw_mut()[at..at + x.len()].copy_from_slice(x);
        self.len += x.len() as u16;
    }
    /// 加长时补零。
    pub fn resize(&mut self, n: usize) {
        self.raw_mut(); // 同上
        let (at, end) = (self.start as usize + self.len as usize, self.start as usize + n);
        assert!(end <= SIZE);
        if end > at {
            self.raw_mut()[at..end].fill(0);
        }
        self.len = n as u16;
    }
    /// 收包用的写入位置。
    pub fn rx(&mut self) -> *mut u8 {
        self.raw_mut()[RX_AT..].as_mut_ptr()
    }
    pub const RX_LEN: usize = SIZE - RX_AT;
    /// 收到的数据报，长 n 字节。
    pub fn datagram(&mut self, n: usize) -> &mut [u8] {
        &mut self.raw_mut()[RX_AT..RX_AT + n]
    }
    /// 数据报的内容（从第 8 字节起，n 字节）就地变成源符号：长度写在它前面两个字节。
    pub fn into_symbol(mut self, n: usize) -> Self {
        (self.start, self.len) = (64, n as u16 + 2);
        self[..2].copy_from_slice(&(n as u16).to_be_bytes());
        self
    }
}
impl Deref for Buf {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        if self.block.is_none() {
            return &[];
        }
        &self.raw()[self.start as usize..self.start as usize + self.len as usize]
    }
}
impl DerefMut for Buf {
    fn deref_mut(&mut self) -> &mut [u8] {
        let (a, b) = (self.start as usize, self.start as usize + self.len as usize);
        if self.block.is_none() {
            return &mut [];
        }
        &mut self.raw_mut()[a..b]
    }
}

impl std::fmt::Debug for Buf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Buf({})", self.len)
    }
}
impl Clone for Buf {
    fn clone(&self) -> Self {
        let mut b = Buf::default();
        if !self.is_vacant() {
            b.extend_from_slice(self);
        }
        b
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn symbol_in_place() {
        let mut b = Buf::default();
        assert!(b.is_empty() && b.is_vacant());
        b.datagram(108)[8..].fill(7);
        let s = b.into_symbol(92);
        assert_eq!(s.len(), 94);
        assert_eq!(s[..3], [0, 92, 7]);
        assert_eq!(s.as_ptr() as usize % 64, 0);
        assert_eq!(&Buf::symbol(&[7; 92])[..], &s[..]);
    }
    #[test]
    fn trim_returns_whole_slabs() {
        let all: Vec<Buf> = (0..20_000).map(|i| Buf::symbol(&[i as u8; 100])).collect();
        let top = pool_bytes();
        assert!(top > 30_000_000);
        let keep = all.into_iter().step_by(5000).collect::<Vec<_>>();
        trim();
        assert!(pool_bytes() < top / 3);
        assert!(keep.iter().enumerate().all(|(i, b)| b[2] == (i * 5000) as u8));
        let more: Vec<Buf> = (0..5000).map(|_| Buf::new()).collect();
        drop((keep, more));
        trim();
        assert!(pool_bytes() <= FIRST);
    }
}
