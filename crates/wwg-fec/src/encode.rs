//! 编码：决定每个修复包混入哪些源包、系数是多少，并算出编码符号。
use crate::Gf;
use wwg_base::{Rng, expand};

/// 一个修复包的参数。除种子外都写在包头里；种子是修复包自己的包号，不占字节。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plan {
    pub seed: u64,
    /// 窗口末尾的源包编号。
    pub e: u64,
    /// 窗口里的源包个数，1 到 512。
    pub w: u64,
    /// 交织深度：窗口里相邻两个源包的编号之差，1 到 8。
    pub stride: u64,
    /// 平均每 gap 个源包混入一个，1 到 255。
    pub gap: u64,
}
impl Plan {
    /// 窗口最旧的源包编号；参数不合法时为 None。
    pub fn first(&self) -> Option<u64> {
        self.e.checked_sub(self.w.checked_sub(1)? * self.stride)
    }
    /// 修复包的包头。高 4 位 0x3 是包类型。
    pub fn head(&self) -> [u8; 6] {
        let (w, e) = (self.w - 1, self.e.to_be_bytes());
        [0x30 | ((self.stride - 1) << 1 | w >> 8) as u8, w as u8, e[5], e[6], e[7], self.gap as u8]
    }
    /// 读包头。near 是已知的最大编号，用来还原 e 的高位。
    pub fn read(seed: u64, near: u64, h: &[u8; 6]) -> Plan {
        let e = expand(near, u32::from_be_bytes([0, h[2], h[3], h[4]]) as u64, 24);
        let w = ((h[0] & 1) as u64) << 8 | h[1] as u64;
        Plan { seed, e, w: w + 1, stride: (h[0] >> 1 & 7) as u64 + 1, gap: h[5].max(1) as u64 }
    }
}

/// 混入的源包编号与系数，编号从小到大。
/// 从窗口最旧的一端开始，每次随机前进 1 到 2·gap−1 个；gap 为 1 时全部取。
pub fn mix(p: Plan) -> impl Iterator<Item = (u64, u8)> {
    let mut rng = Rng(p.seed);
    let mut j = ((rng.next() >> 32) * p.gap) >> 32;
    std::iter::from_fn(move || {
        if j >= p.w {
            return None;
        }
        let x = rng.next();
        let c = (((x & 0xffff_ffff) * 255) >> 32) as u8 + 1;
        let sid = p.e - (p.w - 1 - j) * p.stride;
        j += 1 + (((x >> 32) * (2 * p.gap - 1)) >> 32);
        Some((sid, c))
    })
}

/// 把编码符号追加到 out 后面，长度取混入的源符号中最长的。
/// symbol 按编号给出源符号，窗口里的编号都必须还在。
pub fn encode<'a>(gf: &Gf, plan: Plan, symbol: impl Fn(u64) -> &'a [u8], out: &mut Vec<u8>) {
    let at = out.len();
    // 每次合并 8 个源包，直接在栈上分组。
    let mut list = mix(plan).map(|(i, c)| (symbol(i), c));
    let mut take = || -> [(&[u8], u8); 8] { std::array::from_fn(|_| list.next().unwrap_or((&[], 0))) };
    let mut group = take();
    loop {
        let len = group.iter().map(|x| x.0.len()).max().unwrap_or(0);
        if len == 0 {
            break;
        }
        if out.len() < at + len {
            out.resize(at + len, 0);
        }
        let next = take();
        gf.mul_add8(&mut out[at..], &group, Some(&next));
        group = next;
    }
}
