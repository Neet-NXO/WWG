/// SplitMix64。用于 FEC 系数、抖动和仿真，不能用于密钥。
#[derive(Clone, Debug)]
pub struct Rng(pub u64);
impl Rng {
    #[allow(clippy::should_implement_trait)]
    #[inline]
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    /// [0, 1)
    pub fn unit(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }
    pub fn range(&mut self, a: f64, b: f64) -> f64 {
        a + (b - a) * self.unit()
    }
    /// [0, n)
    pub fn below(&mut self, n: u64) -> u64 {
        ((self.next() as u128 * n as u128) >> 64) as u64
    }
}

/// 操作系统的加密随机数。取不到时无法安全运行，直接终止。
pub fn random(out: &mut [u8]) {
    getrandom::fill(out).expect("操作系统随机数不可用");
}
pub fn random_u64() -> u64 {
    let mut b = [0; 8];
    random(&mut b);
    u64::from_ne_bytes(b)
}
/// [0, n) 内均匀分布的加密随机数。
pub fn random_below(n: u64) -> u64 {
    ((random_u64() as u128 * n as u128) >> 64) as u64
}
/// [a, b) 内均匀分布的加密随机数，用于定时和长度抖动。
pub fn rand_range(a: f64, b: f64) -> f64 {
    a + (b - a) * (random_u64() >> 11) as f64 / (1u64 << 53) as f64
}
