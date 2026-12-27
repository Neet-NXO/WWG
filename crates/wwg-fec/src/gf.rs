//! GF(2^8) 乘加：各平台的向量实现，运行时选择。不依赖操作系统。

/// 乘加所用的指令集，运行时检测；都没有时用标量查表。
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Isa {
    #[cfg(target_arch = "x86_64")]
    Avx512, // 还需要 GFNI
    #[cfg(target_arch = "x86_64")]
    Avx2Gfni,
    #[cfg(target_arch = "x86_64")]
    Avx2,
    #[cfg(target_arch = "aarch64")]
    Neon,
    Scalar,
}
impl Isa {
    /// 本机可用的全部指令集，快的在前。
    pub fn all() -> Vec<Isa> {
        #[cfg(target_arch = "x86_64")]
        let fast = {
            let (avx2, gfni) = (std::is_x86_feature_detected!("avx2"), std::is_x86_feature_detected!("gfni"));
            let wide = gfni && std::is_x86_feature_detected!("avx512bw");
            [wide.then_some(Isa::Avx512), (gfni && avx2).then_some(Isa::Avx2Gfni), avx2.then_some(Isa::Avx2)]
        };
        #[cfg(target_arch = "aarch64")]
        let fast = [Some(Isa::Neon)]; // 64 位 ARM 一律具备
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        let fast = [None];
        fast.into_iter().flatten().chain([Isa::Scalar]).collect()
    }
    pub fn best() -> Isa {
        Self::all()[0]
    }
}

/// GF(2^8)，多项式 0x11D。表有十几 KB，全程序共用一份，见 [`gf`]。
pub struct Gf {
    exp: [u8; 512],
    log: [u8; 256],
    lo: Box<[[u8; 16]; 256]>,
    hi: Box<[[u8; 16]; 256]>,
    pub isa: Isa,
    mat: Box<[u64; 256]>,
}
/// 全程序共用的表，按本机最快的指令集运算。
pub fn gf() -> &'static Gf {
    static G: std::sync::OnceLock<Gf> = std::sync::OnceLock::new();
    G.get_or_init(Gf::new)
}
impl Default for Gf {
    fn default() -> Self {
        Self::new()
    }
}
impl Gf {
    pub fn new() -> Self {
        let mut g = Gf { exp: [0; 512], log: [0; 256], lo: Box::new([[0; 16]; 256]), hi: Box::new([[0; 16]; 256]), isa: Isa::best(), mat: Box::new([0; 256]) };
        let mut x = 1u16;
        for i in 0..255 {
            g.exp[i] = x as u8;
            g.exp[i + 255] = x as u8;
            g.log[x as usize] = i as u8;
            x <<= 1;
            if x & 256 != 0 {
                x ^= 0x11D;
            }
        }
        for c in 0..=255u8 {
            for n in 0..16u8 {
                g.lo[c as usize][n as usize] = g.mul(c, n);
                g.hi[c as usize][n as usize] = g.mul(c, n << 4);
            }
            // 乘以 c 的 8×8 比特矩阵；输出第 i 位对应第 7-i 个字节。
            for i in 0..8 {
                for j in 0..8 {
                    g.mat[c as usize] |= ((g.mul(c, 1 << j) >> i & 1) as u64) << (8 * (7 - i) + j);
                }
            }
        }
        g
    }
    pub fn mul(&self, a: u8, b: u8) -> u8 {
        if a == 0 || b == 0 {
            return 0;
        }
        self.exp[self.log[a as usize] as usize + self.log[b as usize] as usize]
    }
    pub fn inv(&self, a: u8) -> u8 {
        self.exp[255 - self.log[a as usize] as usize]
    }
    /// dst[..src.len()] ^= c * src
    pub fn mul_add(&self, dst: &mut [u8], src: &[u8], c: u8) {
        let dst = &mut dst[..src.len()];
        let done = self.blocks(dst, src, c);
        // 剩下的不足一整块，补零凑满再算。系数往往只有几十上百字节，逐字节算会占去一大半时间。
        for (d, s) in dst[done..].chunks_mut(32).zip(src[done..].chunks(32)) {
            let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
            a[..d.len()].copy_from_slice(d);
            b[..s.len()].copy_from_slice(s);
            if self.blocks(&mut a, &b, c) == 0 {
                let (lo, hi) = (&self.lo[c as usize], &self.hi[c as usize]);
                a.iter_mut().zip(b).for_each(|(d, s)| *d ^= lo[(s & 15) as usize] ^ hi[(s >> 4) as usize]);
            }
            d.copy_from_slice(&a[..d.len()]);
        }
    }
    /// 只算前面的整块，返回算到哪里；两者等长。没有向量指令时返回 0。
    fn blocks(&self, dst: &mut [u8], src: &[u8], c: u8) -> usize {
        assert_eq!(dst.len(), src.len());
        // 安全性：isa 只取本机具备的指令集；函数只访问 src.len() 以内的部分。
        unsafe {
            match self.isa {
                #[cfg(target_arch = "x86_64")]
                Isa::Avx512 => mul_add_avx512(self.mat[c as usize], dst, src),
                #[cfg(target_arch = "x86_64")]
                Isa::Avx2Gfni | Isa::Avx2 => mul_add_avx2(&self.lo[c as usize], &self.hi[c as usize], dst, src),
                #[cfg(target_arch = "aarch64")]
                Isa::Neon => mul_add_neon(&self.lo[c as usize], &self.hi[c as usize], dst, src),
                _ => 0,
            }
        }
    }
    /// dst ^= Σ c·src；每个 src 都不得长于 dst。
    pub fn mul_add_many(&self, dst: &mut [u8], srcs: &[(&[u8], u8)]) {
        // 不足 8 个时用空的源补齐。
        let mut rest = srcs.chunks(8).map(|c| std::array::from_fn(|i| c.get(i).copied().unwrap_or((&[], 0))));
        let mut now = rest.next();
        while let Some(group) = now {
            now = rest.next();
            self.mul_add8(dst, &group, now.as_ref());
        }
    }
    /// 一次合并 8 个源；next 是随后要合并的一组，计算时顺便预取。
    /// 源包散落在几兆字节的历史里，多数不在二级缓存中，不预取时一半时间花在等内存上。
    pub fn mul_add8(&self, dst: &mut [u8], group: &[(&[u8], u8); 8], next: Option<&[(&[u8], u8); 8]>) {
        let next = next.unwrap_or(group);
        let (short, long) = group.iter().fold((usize::MAX, 0), |a, s| (a.0.min(s.0.len()), a.1.max(s.0.len())));
        assert!(dst.len() >= long);
        // 安全性：isa 只取本机具备的指令集；各函数只访问 8 个源共有的长度，预取不会引发异常。
        let done = unsafe {
            match self.isa {
                #[cfg(target_arch = "x86_64")]
                Isa::Avx512 => return mul_add8_avx512(&self.mat, &mut dst[..long], group, next),
                #[cfg(target_arch = "x86_64")]
                Isa::Avx2Gfni => mul_add8_avx2_gfni(&self.mat, &mut dst[..short], group, next),
                #[cfg(target_arch = "x86_64")]
                Isa::Avx2 => mul_add8_avx2(&self.lo, &self.hi, &mut dst[..short], group, next),
                #[cfg(target_arch = "aarch64")]
                Isa::Neon => mul_add8_neon(&self.lo, &self.hi, &mut dst[..short], group, next),
                _ => 0,
            }
        };
        for (s, c) in group {
            if s.len() > done {
                self.mul_add(&mut dst[done..], &s[done..], *c);
            }
        }
    }
    /// v = c * v
    pub fn scale(&self, v: &mut [u8], c: u8) {
        // c·v = v + (c+1)·v
        for part in v.chunks_mut(256) {
            let mut old = [0u8; 256];
            old[..part.len()].copy_from_slice(part);
            self.mul_add(part, &old[..part.len()], c ^ 1);
        }
    }
}

/// 尾部用掩码，全部算完。
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,avx512bw,gfni")]
unsafe fn mul_add_avx512(mat: u64, dst: &mut [u8], src: &[u8]) -> usize {
    use std::arch::x86_64::*;
    let m = _mm512_set1_epi64(mat as i64);
    let mut i = 0;
    while i < src.len() {
        let keep = if src.len() - i >= 64 { u64::MAX } else { (1u64 << (src.len() - i)) - 1 };
        let x = _mm512_maskz_loadu_epi8(keep, src.as_ptr().add(i).cast());
        let d = dst.as_mut_ptr().add(i).cast();
        let y = _mm512_xor_si512(_mm512_maskz_loadu_epi8(keep, d), _mm512_gf2p8affine_epi64_epi8::<0>(x, m));
        _mm512_mask_storeu_epi8(d, keep, y);
        i += 64;
    }
    src.len()
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn mul_add_avx2(lo: &[u8; 16], hi: &[u8; 16], dst: &mut [u8], src: &[u8]) -> usize {
    use std::arch::x86_64::*;
    let l = _mm256_broadcastsi128_si256(_mm_loadu_si128(lo.as_ptr().cast()));
    let h = _mm256_broadcastsi128_si256(_mm_loadu_si128(hi.as_ptr().cast()));
    let m = _mm256_set1_epi8(15);
    let mut i = 0;
    while i + 32 <= src.len() {
        let s = _mm256_loadu_si256(src.as_ptr().add(i).cast());
        let a = _mm256_shuffle_epi8(l, _mm256_and_si256(s, m));
        let b = _mm256_shuffle_epi8(h, _mm256_and_si256(_mm256_srli_epi16(s, 4), m));
        let d = dst.as_mut_ptr().add(i).cast::<__m256i>();
        _mm256_storeu_si256(d, _mm256_xor_si256(_mm256_loadu_si256(d), _mm256_xor_si256(a, b)));
        i += 32;
    }
    i
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,avx512bw,gfni")]
unsafe fn mul_add8_avx512(mat: &[u64; 256], dst: &mut [u8], srcs: &[(&[u8], u8); 8], next: &[(&[u8], u8); 8]) {
    use std::arch::x86_64::*;
    let mut m = [_mm512_setzero_si512(); 8];
    for k in 0..8 {
        m[k] = _mm512_set1_epi64(mat[srcs[k].1 as usize] as i64);
    }
    let whole = srcs.iter().map(|s| s.0.len()).min().unwrap() / 64 * 64;
    let mut i = 0;
    while i < whole {
        let mut d = _mm512_loadu_si512(dst.as_ptr().add(i).cast());
        for k in 0..8 {
            let x = _mm512_loadu_si512(srcs[k].0.as_ptr().add(i).cast());
            d = _mm512_xor_si512(d, _mm512_gf2p8affine_epi64_epi8::<0>(x, m[k]));
            _mm_prefetch::<_MM_HINT_T0>(next[k].0.as_ptr().wrapping_add(i).cast());
        }
        _mm512_storeu_si512(dst.as_mut_ptr().add(i).cast(), d);
        i += 64;
    }
    // 尾部，以及各源长短不一的部分：超出长度的字节用掩码当作零。
    let mask = |len: usize, i: usize| if len >= i + 64 { u64::MAX } else { (1u64 << len.saturating_sub(i)) - 1 };
    while i < dst.len() {
        let keep = mask(dst.len(), i);
        let mut d = _mm512_maskz_loadu_epi8(keep, dst.as_ptr().add(i).cast());
        for k in 0..8 {
            let part = mask(srcs[k].0.len(), i);
            if part != 0 {
                let x = _mm512_maskz_loadu_epi8(part, srcs[k].0.as_ptr().add(i).cast());
                d = _mm512_xor_si512(d, _mm512_gf2p8affine_epi64_epi8::<0>(x, m[k]));
            }
        }
        _mm512_mask_storeu_epi8(dst.as_mut_ptr().add(i).cast(), keep, d);
        i += 64;
    }
}

/// 没有 AVX-512 的较新 x86（英特尔 12 代以后的桌面和笔记本）：256 位的 GFNI。返回处理到的位置。
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,gfni")]
unsafe fn mul_add8_avx2_gfni(mat: &[u64; 256], dst: &mut [u8], srcs: &[(&[u8], u8); 8], next: &[(&[u8], u8); 8]) -> usize {
    use std::arch::x86_64::*;
    let m: [__m256i; 8] = std::array::from_fn(|k| _mm256_set1_epi64x(mat[srcs[k].1 as usize] as i64));
    let mut i = 0;
    while i + 32 <= dst.len() {
        let mut d = _mm256_loadu_si256(dst.as_ptr().add(i).cast());
        for k in 0..8 {
            let x = _mm256_loadu_si256(srcs[k].0.as_ptr().add(i).cast());
            d = _mm256_xor_si256(d, _mm256_gf2p8affine_epi64_epi8::<0>(x, m[k]));
        }
        if i % 64 == 0 {
            for s in next {
                _mm_prefetch::<_MM_HINT_T0>(s.0.as_ptr().wrapping_add(i).cast());
            }
        }
        _mm256_storeu_si256(dst.as_mut_ptr().add(i).cast(), d);
        i += 32;
    }
    i
}

/// 更早的 x86：高低半字节各查一次表。
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn mul_add8_avx2(lo: &[[u8; 16]; 256], hi: &[[u8; 16]; 256], dst: &mut [u8], srcs: &[(&[u8], u8); 8], next: &[(&[u8], u8); 8]) -> usize {
    use std::arch::x86_64::*;
    let table = |t: &[[u8; 16]; 256], c: u8| _mm256_broadcastsi128_si256(_mm_loadu_si128(t[c as usize].as_ptr().cast()));
    let t: [(__m256i, __m256i); 8] = std::array::from_fn(|k| (table(lo, srcs[k].1), table(hi, srcs[k].1)));
    let low = _mm256_set1_epi8(15);
    let mut i = 0;
    while i + 32 <= dst.len() {
        let mut d = _mm256_loadu_si256(dst.as_ptr().add(i).cast());
        for k in 0..8 {
            let x = _mm256_loadu_si256(srcs[k].0.as_ptr().add(i).cast());
            let a = _mm256_shuffle_epi8(t[k].0, _mm256_and_si256(x, low));
            let b = _mm256_shuffle_epi8(t[k].1, _mm256_and_si256(_mm256_srli_epi16::<4>(x), low));
            d = _mm256_xor_si256(d, _mm256_xor_si256(a, b));
        }
        if i % 64 == 0 {
            for s in next {
                _mm_prefetch::<_MM_HINT_T0>(s.0.as_ptr().wrapping_add(i).cast());
            }
        }
        _mm256_storeu_si256(dst.as_mut_ptr().add(i).cast(), d);
        i += 32;
    }
    i
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn mul_add_neon(lo: &[u8; 16], hi: &[u8; 16], dst: &mut [u8], src: &[u8]) -> usize {
    use std::arch::aarch64::*;
    let (l, h) = (vld1q_u8(lo.as_ptr()), vld1q_u8(hi.as_ptr()));
    let low = vdupq_n_u8(15);
    let mut i = 0;
    while i + 16 <= src.len() {
        let x = vld1q_u8(src.as_ptr().add(i));
        let p = veorq_u8(vqtbl1q_u8(l, vandq_u8(x, low)), vqtbl1q_u8(h, vshrq_n_u8::<4>(x)));
        let d = dst.as_mut_ptr().add(i);
        vst1q_u8(d, veorq_u8(vld1q_u8(d), p));
        i += 16;
    }
    i
}

/// ARM（手机、苹果电脑）：高低半字节各查一次表，16 张表正好都能放进寄存器。
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn mul_add8_neon(lo: &[[u8; 16]; 256], hi: &[[u8; 16]; 256], dst: &mut [u8], srcs: &[(&[u8], u8); 8], next: &[(&[u8], u8); 8]) -> usize {
    use std::arch::aarch64::*;
    let t: [(uint8x16_t, uint8x16_t); 8] = std::array::from_fn(|k| (vld1q_u8(lo[srcs[k].1 as usize].as_ptr()), vld1q_u8(hi[srcs[k].1 as usize].as_ptr())));
    let low = vdupq_n_u8(15);
    let mut i = 0;
    while i + 16 <= dst.len() {
        let mut d = vld1q_u8(dst.as_ptr().add(i));
        for k in 0..8 {
            let x = vld1q_u8(srcs[k].0.as_ptr().add(i));
            let a = vqtbl1q_u8(t[k].0, vandq_u8(x, low));
            d = veorq_u8(d, veorq_u8(a, vqtbl1q_u8(t[k].1, vshrq_n_u8::<4>(x))));
        }
        if i % 64 == 0 {
            for s in next {
                std::arch::asm!("prfm pldl1keep, [{}]", in(reg) s.0.as_ptr().wrapping_add(i), options(nostack, preserves_flags));
            }
        }
        vst1q_u8(dst.as_mut_ptr().add(i), d);
        i += 16;
    }
    i
}

#[cfg(test)]
mod tests {
    use super::*;
    use wwg_base::Rng;
    #[test]
    fn many_matches_scalar() {
        for isa in Isa::all() {
            let mut g = Gf::new();
            g.isa = isa;
            let mut rng = Rng(3);
            let src: Vec<Vec<u8>> = (0..21).map(|i| (0..1400 + i * 7).map(|_| rng.next() as u8).collect()).collect();
            let co: Vec<u8> = (0..21).map(|_| rng.next() as u8).collect();
            let mut want = vec![7u8; 1600];
            for (s, c) in src.iter().zip(&co) {
                for (d, x) in want.iter_mut().zip(s) {
                    *d ^= g.mul(*c, *x);
                }
            }
            let mut got = vec![7u8; 1600];
            let list: Vec<(&[u8], u8)> = src.iter().zip(&co).map(|(s, c)| (&s[..], *c)).collect();
            g.mul_add_many(&mut got, &list);
            assert_eq!(got, want, "{isa:?}");
            // 各种长度的单个源，超出的部分不能动。
            for n in (0..200).chain([1400]) {
                let (src, c) = (&src[0][..n], co[n % 21]);
                let (mut got, mut all) = (vec![7u8; 1600], src.to_vec());
                g.mul_add(&mut got, src, c);
                assert!((0..1600).all(|i| got[i] == 7 ^ src.get(i).map_or(0, |&x| g.mul(c, x))), "{isa:?} {n}");
                g.scale(&mut all, c);
                assert!((0..n).all(|i| all[i] == g.mul(c, src[i])), "{isa:?} {n}");
            }
        }
    }
}
