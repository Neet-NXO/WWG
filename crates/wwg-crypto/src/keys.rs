//! 会话密钥（按包号分纪元单向推进）和重放窗口。
use crate::hash::{Key, kdf, kdf_into};
use crate::header::{HEAD, head, mask_for, relay_head};
use crate::{Aead, Cipher, Mask, NodeId, TAG};
use zeroize::Zeroizing;

/// 每把密钥最多加密 2²² 个包。
const EPOCH_BITS: u32 = 22;
/// 包号上限。快用完时握手不再接续，双方从 0 重新开始，见 [`EPOCH_LAST`]。
pub const PN_LIMIT: u64 = 1 << 40;
/// 到了这个纪元就不再接续，还剩约 43 亿个包可用。
pub(crate) const EPOCH_LAST: u32 = (PN_LIMIT >> EPOCH_BITS) as u32 - 1024;

fn epoch_of(pn: u64) -> u32 {
    (pn >> EPOCH_BITS) as u32
}

/// 一个纪元的密钥。
struct Epoch {
    aead: Aead,
    iv: Zeroizing<[u8; 12]>,
}
impl Epoch {
    fn new(root: &Key, cipher: Cipher) -> Epoch {
        let mut okm = Zeroizing::new([0; 44]);
        kdf_into(&root.0, "key", &[], &mut okm[..]);
        let (key, iv) = okm.split_first_chunk().expect("长度固定");
        Epoch { aead: Aead::new(cipher, key), iv: Zeroizing::new(iv.try_into().expect("长度固定")) }
    }
    fn nonce(&self, pn: u64) -> [u8; 12] {
        let mut n = *self.iv;
        for (a, b) in n[4..].iter_mut().zip(pn.to_be_bytes()) {
            *a ^= b;
        }
        n
    }
}
fn next(root: &Key) -> Key {
    Key(kdf(&root.0, "next", &[]))
}

/// 发送方向的一类流。
struct Tx {
    epoch: u32,
    now: Epoch,
    /// 下一个纪元的根密钥。当前纪元的根密钥用完即清除。
    root: Key,
}
impl Tx {
    fn new(root: Key, epoch: u32, cipher: Cipher) -> Tx {
        Tx { epoch, now: Epoch::new(&root, cipher), root: next(&root) }
    }
    #[cold]
    fn advance(&mut self, to: u32, cipher: Cipher) {
        assert!(to > self.epoch, "包号倒退：旧密钥已经清除");
        let mut root = self.root.clone();
        for _ in self.epoch + 1..to {
            root = next(&root);
        }
        *self = Tx::new(root, to, cipher);
    }
}

/// 接收方向的一类流。
struct Rx {
    epoch: u32,
    now: Epoch,
    before: Option<Epoch>,
    /// 下一个纪元的密钥。第一次有包声称属于它时推导，认证通过后才换上；
    /// 留着它，伪造的包就不能让我们反复推导。
    after: Option<Epoch>,
    /// 下一个纪元的根密钥。
    root: Key,
}
impl Rx {
    fn new(root: Key, epoch: u32, cipher: Cipher) -> Rx {
        Rx { epoch, now: Epoch::new(&root, cipher), before: None, after: None, root: next(&root) }
    }
}

/// 一次握手得到的会话密钥。包号属于链路，换钥后接着用。
pub struct Session {
    /// 两端的索引。
    pub local: u32,
    pub remote: u32,
    pub peer: NodeId,
    /// 对端用来接收的加密方式。
    pub cipher: Cipher,
    pub initiator: bool,
    /// 建立时刻。
    pub created: f64,
    /// 响应方收到首个有效的传输包之后才为真；在此之前不得用它发送，也不能认为对端就是 peer。
    pub confirmed: bool,
    /// 起始纪元：[发送, 接收][S]。
    pub start: [[u32; 2]; 2],
    /// 本机用来接收的加密方式。
    own: Cipher,
    mask: Mask,
    tx: [Tx; 2],
    rx: [Rx; 2],
}

/// 建立会话所需的各项，两端各自填写。
pub(crate) struct Setup<'a> {
    pub chain: &'a Key,
    pub h2: &'a [u8; 32],
    pub initiator: bool,
    pub local: u32,
    pub remote: u32,
    pub peer: NodeId,
    pub cipher: Cipher,
    pub own: Cipher,
    pub start: [[u32; 2]; 2],
    pub nok: &'a Key,
    pub now: f64,
}

impl Session {
    pub(crate) fn new(s: Setup) -> Session {
        // 方向 0 为发起方到响应方。
        let root = |dir: u8, class: u8| Key(kdf(&s.chain.0, "data", &[s.h2, &[dir], &[class]]));
        let (out, back) = (!s.initiator as u8, s.initiator as u8);
        Session {
            local: s.local,
            remote: s.remote,
            peer: s.peer,
            cipher: s.cipher,
            initiator: s.initiator,
            created: s.now,
            confirmed: s.initiator,
            start: s.start,
            own: s.own,
            mask: mask_for(s.nok, &s.peer, s.cipher),
            tx: [0, 1].map(|c| Tx::new(root(out, c), s.start[0][c as usize], s.cipher)),
            rx: [0, 1].map(|c| Rx::new(root(back, c), s.start[1][c as usize], s.own)),
        }
    }
    /// 加密一个包。out 的长度必须是 body 加 24；同一类流的 pn 不得重复，也不得退回以前的纪元。
    #[inline]
    pub fn seal(&mut self, class: u8, pn: u64, body: &[u8], out: &mut [u8]) {
        assert!(pn < PN_LIMIT, "包号用尽");
        let tx = &mut self.tx[class as usize];
        let epoch = epoch_of(pn);
        if epoch != tx.epoch {
            tx.advance(epoch, self.cipher);
        }
        let head = head(self.remote, class, pn);
        let (first, rest) = out.split_first_chunk_mut::<HEAD>().expect("输出长度应为内容加 24");
        tx.now.aead.seal(&tx.now.nonce(pn), &head.to_be_bytes(), body, rest);
        *first = self.wrap(head, rest.last_chunk().expect("末尾是标签"));
    }
    /// 解密一个包，class 和 pn 来自 [`crate::Header`]。返回明文长度，明文在 datagram[8..8 + n]。
    /// 重放由 [`Replay`] 检查：先 fresh，这里成功后再 mark。
    #[inline]
    pub fn open(&mut self, class: u8, pn: u64, datagram: &mut [u8]) -> Option<usize> {
        let rx = self.rx.get_mut(class as usize)?;
        let epoch = epoch_of(pn);
        let ahead = epoch == rx.epoch + 1;
        let key = if epoch == rx.epoch {
            &rx.now
        } else if ahead {
            rx.after.get_or_insert_with(|| Epoch::new(&rx.root, self.own))
        } else if epoch + 1 == rx.epoch {
            rx.before.as_ref()?
        } else {
            return None;
        };
        let aad = head(self.local, class, pn).to_be_bytes();
        let n = key.aead.open(&key.nonce(pn), &aad, datagram.get_mut(HEAD..)?)?;
        if ahead {
            rx.before = Some(std::mem::replace(&mut rx.now, rx.after.take()?));
            rx.root = next(&rx.root);
            rx.epoch = epoch;
        }
        self.confirmed = true;
        Some(n)
    }
    /// 包号所在的纪元现在是否可能解开。收包时用它过滤随机的垃圾，再做解密。
    #[inline]
    pub fn expects(&self, class: u8, pn: u64) -> bool {
        let rx = &self.rx[class as usize & 1];
        let epoch = epoch_of(pn);
        epoch == rx.epoch || epoch == rx.epoch + 1 || (epoch + 1 == rx.epoch && rx.before.is_some())
    }
    /// 当前纪元：[发送, 接收][S]。
    pub fn epochs(&self) -> [[u32; 2]; 2] {
        [[self.tx[0].epoch, self.tx[1].epoch], [self.rx[0].epoch, self.rx[1].epoch]]
    }
    /// 给头明文加上对端的掩码。
    #[inline]
    fn wrap(&self, head: u64, tag: &[u8; TAG]) -> [u8; HEAD] {
        (head ^ self.mask.mask(tag)).to_be_bytes()
    }
    /// 发给对端的中继头。tag 是内层数据报的末尾 16 字节。
    #[inline]
    pub fn relay_head(&self, circuit: u32, count: u64, tag: &[u8; TAG]) -> [u8; HEAD] {
        relay_head(&self.mask, circuit, count, tag)
    }
    /// 对端已经拿到新的 NOK：以后发给它的包改用新的头部掩码。
    pub fn set_nok(&mut self, nok: &Key) {
        self.mask = mask_for(nok, &self.peer, self.cipher);
    }
}
impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Session({} -> {}, {})", self.local, self.remote, self.peer)
    }
}

/// 重放窗口，按流类各一个。属于链路，换钥后继续用。
pub struct Replay {
    win: [Window; 2],
    at: f64,
}
struct Window {
    /// 环形位图，按 64 位的字计；1 表示见过。
    bits: Vec<u64>,
    /// 见过的最大包号加一。
    top: u64,
    /// 上次调整大小时的 top。
    base: u64,
}
const SMALLEST: u64 = 1024;
const LARGEST: u64 = 131_072;

impl Default for Replay {
    fn default() -> Self {
        Replay::new()
    }
}
impl Replay {
    pub fn new() -> Replay {
        Replay { win: [0, 1].map(|_| Window { bits: vec![0; SMALLEST as usize / 64], top: 0, base: 0 }), at: 0.0 }
    }
    /// 是否没有见过。比窗口下沿还旧的无从判断，算重复。只查不改。
    #[inline]
    pub fn fresh(&self, class: u8, pn: u64) -> bool {
        let w = &self.win[class as usize & 1];
        let n = w.bits.len() as u64;
        pn >= w.top || (pn / 64 + n > (w.top - 1) / 64 && w.bits[(pn / 64 % n) as usize] >> (pn % 64) & 1 == 0)
    }
    /// 登记。只能在认证通过之后调用，否则伪造的包可以推动窗口。
    #[inline]
    pub fn mark(&mut self, class: u8, pn: u64) {
        let w = &mut self.win[class as usize & 1];
        let (n, word) = (w.bits.len() as u64, pn / 64);
        if pn >= w.top {
            // 新进入窗口的字清零；一次跳过整个窗口时全部清零。
            let from = if w.top == 0 { 0 } else { (w.top - 1) / 64 + 1 };
            for i in from.max((word + 1).saturating_sub(n))..=word {
                w.bits[(i % n) as usize] = 0;
            }
            w.top = pn + 1;
        } else if word + n <= (w.top - 1) / 64 {
            return;
        }
        w.bits[(word % n) as usize] |= 1 << (pn % 64);
    }
    /// 按近期速率调整窗口，使它装得下约 1 秒的包。链路每次 poll 时调用即可，不需要专门定时。
    pub fn adjust(&mut self, now: f64) {
        let dt = now - self.at;
        if dt < 0.02 {
            return;
        }
        self.at = now;
        for w in &mut self.win {
            let want = (((w.top - w.base) as f64 / dt) as u64).clamp(SMALLEST, LARGEST).next_power_of_two();
            w.base = w.top;
            let size = w.bits.len() as u64 * 64;
            // 缩小要差到四倍，速率波动时不来回变。
            if want > size || want * 4 <= size {
                w.resize(want / 64);
            }
        }
    }
}
impl Window {
    fn resize(&mut self, n: u64) {
        let (old, last) = (self.bits.len() as u64, self.top.saturating_sub(1) / 64);
        let mut bits = vec![0; n as usize];
        for i in (last + 1).saturating_sub(n)..=last {
            // 旧窗口没有覆盖的部分无从判断，一律算见过。
            bits[(i % n) as usize] = if i + old > last { self.bits[(i % old) as usize] } else { u64::MAX };
        }
        self.bits = bits;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::unhex;
    use std::collections::HashSet;
    use wwg_base::Rng;

    fn pair(start_a: [u32; 2], start_b: [u32; 2], ca: Cipher, cb: Cipher) -> (Session, Session) {
        let make = |initiator: bool| {
            let (local, remote) = if initiator { (11, 22) } else { (22, 11) };
            Session::new(Setup {
                chain: &Key([1; 32]),
                h2: &[2; 32],
                initiator,
                local,
                remote,
                peer: NodeId([if initiator { 0xbb } else { 0xaa }; 32]),
                cipher: if initiator { cb } else { ca },
                own: if initiator { ca } else { cb },
                start: if initiator { [start_a, start_b] } else { [start_b, start_a] },
                nok: &Key([3; 32]),
                now: 5.0,
            })
        };
        (make(true), make(false))
    }
    fn send(a: &mut Session, class: u8, pn: u64, body: &[u8]) -> Vec<u8> {
        let mut out = vec![0; body.len() + 24];
        a.seal(class, pn, body, &mut out);
        out
    }
    fn recv(b: &mut Session, class: u8, pn: u64, d: &[u8]) -> Option<Vec<u8>> {
        let mut d = d.to_vec();
        let n = b.open(class, pn, &mut d)?;
        Some(d[8..8 + n].to_vec())
    }

    /// 期望值由另一份按 design.md 独立写成的 Python 实现给出。
    #[test]
    fn packet_vectors() {
        for (cipher, want) in [
            (Cipher::Aes, "dd1483b964b6a10bf9a04cb15b713ab1b9425d6dc637f2f690038aeb8d"),
            (Cipher::ChaCha, "6ae4047308fe9a116140af5ca704fd7ba47a6bd8651232337ddd96199f"),
        ] {
            let (mut a, _) = pair([2, 0], [0; 2], cipher, cipher);
            assert_eq!(send(&mut a, 0, (4 << 22) + 7, b"hello"), unhex(want));
        }
    }
    #[test]
    fn both_ways_both_classes() {
        for (ca, cb) in [(Cipher::Aes, Cipher::Aes), (Cipher::ChaCha, Cipher::Aes), (Cipher::ChaCha, Cipher::ChaCha)] {
            let (mut a, mut b) = pair([0; 2], [0; 2], ca, cb);
            assert!(a.confirmed && !b.confirmed);
            let mut seen = HashSet::new();
            for class in 0..2 {
                for pn in [0, 1, 77, (1 << 22) - 1] {
                    let d = send(&mut a, class, pn, b"hello");
                    let mask = mask_for(&Key([3; 32]), &NodeId([0xbb; 32]), cb);
                    let h = u64::from_be_bytes(*d.first_chunk().unwrap()) ^ mask.mask(d.last_chunk().unwrap());
                    assert_eq!(h, head(22, class, pn));
                    assert_eq!(recv(&mut b, class ^ 1, pn, &d), None);
                    assert_eq!(recv(&mut b, class, pn + 1, &d), None);
                    assert_eq!(recv(&mut b, class, pn, &d).unwrap(), b"hello");
                    assert!(seen.insert(d[8..].to_vec()));
                    let d = send(&mut b, class, pn, b"hello");
                    assert_eq!(recv(&mut a, class, pn, &d).unwrap(), b"hello");
                    assert!(seen.insert(d[8..].to_vec()), "两个方向的密钥必须不同");
                }
            }
            assert!(b.confirmed);
        }
    }
    #[test]
    fn epoch_edges() {
        const E: u64 = 1 << 22;
        let (mut a, mut b) = pair([0; 2], [0; 2], Cipher::Aes, Cipher::Aes);
        let last = send(&mut a, 0, E - 1, b"last");
        let early = send(&mut a, 0, E - 2, b"early");
        let first = send(&mut a, 0, E, b"first");
        let second = send(&mut a, 0, 2 * E + 5, b"second");
        let third = send(&mut a, 0, 3 * E, b"third");

        // 伪造的大包号不得推动状态。
        for _ in 0..3 {
            let mut fake = first.clone();
            fake[10] ^= 1;
            assert_eq!(recv(&mut b, 0, E, &fake), None);
            assert_eq!(recv(&mut b, 0, 2 * E + 5, &second), None); // 超前 2 个
        }
        assert!(b.epochs()[1] == [0, 0] && !b.confirmed);
        assert!(b.expects(0, 0) && b.expects(0, 2 * E - 1) && !b.expects(0, 2 * E));

        assert_eq!(recv(&mut b, 0, E - 1, &last).unwrap(), b"last");
        assert_eq!(recv(&mut b, 0, E, &first).unwrap(), b"first");
        assert_eq!(b.epochs()[1], [1, 0]); // 两类流各走各的
        assert_eq!(recv(&mut b, 0, E - 2, &early).unwrap(), b"early"); // 前一纪元还留着
        assert_eq!(recv(&mut b, 0, 2 * E + 5, &second).unwrap(), b"second");
        assert!(!b.expects(0, E - 2) && b.expects(0, E));
        assert_eq!(recv(&mut b, 0, E - 2, &early), None);
        assert_eq!(recv(&mut b, 0, E, &first).unwrap(), b"first");
        assert_eq!(recv(&mut b, 0, 3 * E, &third).unwrap(), b"third");
        assert_eq!(a.epochs()[0], [3, 0]);
    }
    #[test]
    fn starts_at_agreed_epoch() {
        let (mut a, mut b) = pair([7, 3], [2, 9], Cipher::Aes, Cipher::Aes);
        let pn = (7 << 22) + 99;
        let d = send(&mut a, 0, pn, b"x");
        assert!(recv(&mut b, 0, pn, &d).is_some());
        assert!(!b.expects(0, (6 << 22) + 1));
        // 跳过若干纪元时，密钥与逐个推进的结果相同。
        let (mut c, mut e) = pair([4, 3], [2, 9], Cipher::Aes, Cipher::Aes);
        let d1 = send(&mut c, 0, 4 << 22, b"x");
        let d2 = send(&mut c, 0, 5 << 22, b"x");
        let (mut f, _) = pair([4, 3], [2, 9], Cipher::Aes, Cipher::Aes);
        assert!(recv(&mut e, 0, 4 << 22, &d1).is_some() && recv(&mut e, 0, 5 << 22, &d2).is_some());
        let d3 = send(&mut f, 0, 6 << 22, b"y");
        assert_eq!(recv(&mut e, 0, 6 << 22, &d3).unwrap(), b"y");
    }
    #[test]
    #[should_panic(expected = "包号倒退")]
    fn old_epoch_cannot_seal() {
        let (mut a, _) = pair([1, 1], [0; 2], Cipher::Aes, Cipher::Aes);
        send(&mut a, 0, 5, b"x");
    }
    #[test]
    fn garbage() {
        let (_, mut b) = pair([0; 2], [0; 2], Cipher::Aes, Cipher::ChaCha);
        let mut rng = Rng(1);
        for i in 0..3000 {
            let mut d: Vec<u8> = (0..i % 80).map(|_| rng.next() as u8).collect();
            assert_eq!(b.open(rng.next() as u8 & 3, rng.next() >> 24 >> (rng.next() % 40), &mut d), None);
        }
        assert!(!b.confirmed && b.epochs() == [[0; 2]; 2]);
    }
    #[test]
    fn new_nok() {
        let (mut a, mut b) = pair([0; 2], [0; 2], Cipher::Aes, Cipher::Aes);
        a.set_nok(&Key([4; 32]));
        let d = send(&mut a, 1, 3, b"x");
        let mask = mask_for(&Key([4; 32]), &NodeId([0xbb; 32]), Cipher::Aes);
        assert_eq!(u64::from_be_bytes(*d.first_chunk().unwrap()) ^ mask.mask(d.last_chunk().unwrap()), head(22, 1, 3));
        assert!(recv(&mut b, 1, 3, &d).is_some());
    }

    /// 与朴素实现对照：记下全部见过的包号，下沿随位图大小移动；调整大小时已经移出的不再放回。
    #[test]
    fn replay_matches_naive() {
        for seed in 0..60 {
            let mut rng = Rng(seed);
            let mut r = Replay::new();
            let mut seen = [HashSet::new(), HashSet::new()];
            let (mut top, mut floor, mut now) = ([0u64; 2], [0u64; 2], 0.0);
            let spread = [40, 900, 5000, 300_000][seed as usize % 4];
            for _ in 0..4000 {
                let c = rng.below(2) as usize;
                let pn = match rng.below(20) {
                    0 => top[c] + rng.below(spread * 3),
                    1..=9 => top[c] + rng.below(3),
                    _ => top[c].saturating_sub(rng.below(spread)),
                };
                let want = !seen[c].contains(&pn) && pn >= floor[c];
                assert_eq!(r.fresh(c as u8, pn), want, "种子 {seed}，包号 {pn}，最大 {}，下沿 {}", top[c], floor[c]);
                if rng.below(4) > 0 {
                    r.mark(c as u8, pn);
                    seen[c].insert(pn);
                    top[c] = top[c].max(pn + 1);
                }
                // 下沿在移动和调整大小之后各算一次：先移出窗口的，变大以后也不放回来。
                for step in 0..2 {
                    for c in 0..2 {
                        let size = r.win[c].bits.len() as u64;
                        assert!((SMALLEST..=LARGEST).contains(&(size * 64)));
                        floor[c] = floor[c].max((top[c].saturating_sub(1) / 64 + 1).saturating_sub(size) * 64);
                    }
                    if step == 0 && rng.below(50) == 0 {
                        now += [0.001, 0.05, 0.5, 30.0][rng.below(4) as usize];
                        r.adjust(now);
                    }
                }
            }
        }
    }
    #[test]
    fn replay_follows_rate() {
        let mut r = Replay::new();
        let (mut now, mut pn) = (1.0, 0);
        let mut run = |rate: f64, seconds: f64, r: &mut Replay| {
            for _ in 0..(seconds * 100.0) as u32 {
                for _ in 0..(rate / 100.0) as u32 {
                    r.mark(0, pn);
                    pn += 1;
                }
                now += 0.01;
                r.adjust(now);
            }
            (pn, r.win[0].bits.len() * 64)
        };
        assert_eq!(run(300.0, 1.0, &mut r).1, 1024);
        let (pn, size) = run(100_000.0, 0.3, &mut r);
        assert_eq!(size, 131_072);
        assert!(!r.fresh(0, 0) && !r.fresh(0, pn - 1) && r.fresh(0, pn));
        assert_eq!(run(300.0, 1.0, &mut r).1, 1024);
        assert_eq!(r.win[1].bits.len() * 64, 1024);
    }
    #[test]
    fn idle_session_is_small() {
        // 四个 AEAD 上下文各约 600 字节，掩码约 1 KB。
        assert!(size_of::<Session>() < 1024, "{}", size_of::<Session>());
    }
}
