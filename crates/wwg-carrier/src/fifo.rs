//! 流承载的字节队列。空闲的流不占内存：队列取空后，存储交回公用的池。
const CHUNK: usize = 64 << 10;

#[derive(Default)]
pub struct Fifo {
    v: Vec<u8>, // 长度就是容量，全部已初始化，读取时不必反复清零
    at: usize,
    end: usize,
}
impl Fifo {
    pub fn data(&self) -> &[u8] {
        &self.v[self.at..self.end]
    }
    pub fn len(&self) -> usize {
        self.end - self.at
    }
    /// 末尾的空位，至少 n 字节；写好后用 add 计入。
    pub fn tail(&mut self, n: usize) -> &mut [u8] {
        if self.v.len() - self.end < n {
            // 前面空出一半以上才搬动，否则加长，免得反复搬动大段内容。
            if self.at * 2 >= self.v.len() {
                self.v.copy_within(self.at..self.end, 0);
                (self.at, self.end) = (0, self.end - self.at);
            }
            if self.v.len() - self.end < n {
                self.v.resize((self.end + n).max(2 * self.v.len()), 0);
            }
        }
        &mut self.v[self.end..]
    }
    pub fn add(&mut self, n: usize) {
        self.end += n;
        debug_assert!(self.end <= self.v.len());
    }
    /// 最后写入的 n 字节。
    pub fn last(&mut self, n: usize) -> &mut [u8] {
        &mut self.v[self.end - n..self.end]
    }
    pub fn take(&mut self, n: usize) {
        self.at += n;
        debug_assert!(self.at <= self.end);
        if self.at == self.end {
            (self.at, self.end) = (0, 0);
        }
    }
    pub fn clear(&mut self) {
        (self.at, self.end) = (0, 0);
    }
}

/// 暂时没有流在用的存储。
#[derive(Default)]
pub struct Pool(Vec<Vec<u8>>);
impl Pool {
    pub fn get(&mut self) -> Vec<u8> {
        self.0.pop().unwrap_or_else(|| vec![0; CHUNK])
    }
    pub fn put(&mut self, v: Vec<u8>) {
        if v.len() >= CHUNK && self.0.len() < 8 {
            self.0.push(v);
        }
    }
    /// 队列还没有像样的存储时给它一块。
    pub fn lend(&mut self, f: &mut Fifo) {
        if f.len() == 0 && f.v.len() < CHUNK {
            f.v = self.get();
        }
    }
    /// 队列已空时收回。
    pub fn reclaim(&mut self, f: &mut Fifo) {
        if f.len() == 0 {
            self.put(std::mem::take(&mut f.v));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn like_a_queue() {
        let mut rng = wwg_base::Rng(1);
        let (mut f, mut pool) = (Fifo::default(), Pool::default());
        let mut model = std::collections::VecDeque::new();
        for i in 0..20_000 {
            if i % 7 == 0 {
                pool.lend(&mut f);
            }
            let (n, m) = (rng.below(3000) as usize, rng.below(3300) as usize);
            for b in &mut f.tail(n)[..n] {
                *b = rng.next() as u8;
                model.push_back(*b);
            }
            f.add(n);
            assert_eq!(f.len(), model.len());
            let m = m.min(f.len());
            assert!(f.data()[..m].iter().eq(model.drain(..m).collect::<Vec<_>>().iter()));
            f.take(m);
            pool.reclaim(&mut f);
        }
        assert!(f.v.len() < 1 << 20);
    }
}
