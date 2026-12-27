use std::collections::VecDeque;

/// 按编号连续存放的一段记录，编号从 base 起。只占实际跨度的内存。
#[derive(Debug)]
pub struct Seq<T> {
    base: u64,
    q: VecDeque<T>,
}
impl<T> Default for Seq<T> {
    fn default() -> Self {
        Seq { base: 0, q: VecDeque::new() }
    }
}
impl<T> Seq<T> {
    /// 从编号 base 开始。
    pub fn at(base: u64) -> Self {
        Seq { base, q: VecDeque::new() }
    }
    pub fn base(&self) -> u64 {
        self.base
    }
    /// 下一个要存入的编号。
    pub fn end(&self) -> u64 {
        self.base + self.q.len() as u64
    }
    pub fn len(&self) -> usize {
        self.q.len()
    }
    #[inline]
    pub fn get(&self, i: u64) -> Option<&T> {
        self.q.get(i.checked_sub(self.base)? as usize)
    }
    #[inline]
    pub fn get_mut(&mut self, i: u64) -> Option<&mut T> {
        self.q.get_mut(i.checked_sub(self.base)? as usize)
    }
    /// 从最早的一条起，满足 f 的都排在前面；返回第一条不满足的编号。
    pub fn split(&self, f: impl FnMut(&T) -> bool) -> u64 {
        self.base + self.q.partition_point(f) as u64
    }
    pub fn push(&mut self, x: T) {
        self.q.push_back(x);
    }
    pub fn front(&self) -> Option<&T> {
        self.q.front()
    }
    pub fn pop(&mut self) -> Option<T> {
        let x = self.q.pop_front()?;
        self.base += 1;
        Some(x)
    }
    /// 空闲时收回内存。
    pub fn shrink(&mut self) {
        self.q.shrink_to(0);
    }
}
