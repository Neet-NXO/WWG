//! 虚拟时钟下的多节点握手测试。
use super::*;
use crate::fragment::{DATAGRAM_MAX, OVERHEAD};
use crate::header::{HEAD, head, mask_for};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use wwg_base::Rng;

const T0: f64 = 1000.0;
impl Source for u8 {
    fn place(&self) -> u64 {
        *self as u64
    }
}
impl Source for u32 {
    fn place(&self) -> u64 {
        *self as u64
    }
}
const UNIX: u64 = 1_800_000_000_000;
fn unix(now: f64) -> u64 {
    UNIX + ((now - T0) * 1000.0) as u64
}

/// 已经加密好、送上线路的一个数据报。
#[derive(Clone)]
struct Out {
    to: To<u8>,
    data: Vec<u8>,
}
fn wire(o: super::Out<u8>) -> Out {
    Out { to: o.to, data: o.piece.seal() }
}

#[derive(Default)]
struct Book {
    peers: HashMap<NodeId, Peer>,
    /// 用这把密钥来的，名单以外的也放行。
    join: Option<Key>,
    /// 查询过的索引；答复过空闲的就算占用。
    used: RefCell<HashSet<u32>>,
}
impl Directory for Book {
    fn peer(&self, id: &NodeId, nok: &Key) -> Option<Peer> {
        self.peers.get(id).cloned().or_else(|| (self.join.as_ref() == Some(nok)).then(|| Peer { open: true, ..Peer::default() }))
    }
    fn index_free(&self, index: u32) -> bool {
        self.used.borrow_mut().insert(index)
    }
}

struct Node {
    id: Arc<Identity>,
    hs: Handshaker<u8>,
    book: Book,
    done: Vec<Established<u8>>,
    keys: usize,
    needed: usize,
    failed: Vec<(f64, u32)>,
    sent: usize,
    got: usize,
}
impl Node {
    fn new(cipher: Cipher, noks: &[Key]) -> Node {
        let id = Arc::new(Identity::generate());
        let mut hs = Handshaker::new(id.clone(), NetworkId([4; 16]), cipher);
        hs.set_noks(noks);
        Node { id, hs, book: Book::default(), done: vec![], keys: 0, needed: 0, failed: vec![], sent: 0, got: 0 }
    }
    fn knows(&mut self, other: &Node) {
        self.book.peers.insert(other.id.id(), Peer { kem: Some(Box::new(*other.id.kem_public())), ..Peer::default() });
    }
    fn peer(&mut self, other: &Node) -> &mut Peer {
        self.book.peers.get_mut(&other.id.id()).unwrap()
    }
    fn start(&mut self, now: f64, to: &Node, target: impl FnOnce(&mut Target)) -> u32 {
        let mut t = Target::new(to.id.id(), to.hs.cipher);
        target(&mut t);
        self.hs.start(now, unix(now), t, &self.book)
    }
    fn receive(&mut self, now: f64, from: u8, data: &mut [u8]) {
        self.got += data.len();
        if let Some(h) = self.hs.header(data, |_| false) {
            self.hs.on_datagram(now, unix(now), from, h, data, &self.book);
        }
        self.collect(now);
    }
    fn collect(&mut self, now: f64) {
        while let Some(e) = self.hs.event() {
            match e {
                Event::Established(e) => self.done.push(*e),
                Event::PeerKey { peer, kem, dsa, .. } => {
                    assert_eq!(NodeId::of(&kem, &dsa), peer);
                    self.keys += 1;
                }
                Event::NeedKey { .. } => self.needed += 1,
                Event::Failed { number, .. } => self.failed.push((now, number)),
            }
        }
    }
    fn outputs(&mut self) -> Vec<Out> {
        let all: Vec<_> = std::iter::from_fn(|| self.hs.output()).map(wire).collect();
        self.sent += all.iter().map(|o| o.data.len()).sum::<usize>();
        all
    }
}
fn nodes(ciphers: [Cipher; 2], noks: &[Key]) -> [Node; 2] {
    let [mut a, mut b] = ciphers.map(|c| Node::new(c, noks));
    a.knows(&b);
    b.knows(&a);
    [a, b]
}
const NOK: Key = Key([1; 32]);

/// 网络的毛病，都是概率。
#[derive(Clone, Copy, Default)]
struct Bad {
    loss: f64,
    twice: f64,
    tamper: f64,
    /// 单向延迟在 [0.02, 0.02 + jitter] 内均匀分布，因此会乱序。
    jitter: f64,
}
struct Net {
    rng: Rng,
    bad: Bad,
    /// 到达时刻、收件节点、来源地址、内容。
    flying: Vec<(f64, usize, u8, Vec<u8>)>,
    now: f64,
}
impl Net {
    fn new(seed: u64, bad: Bad) -> Net {
        Net { rng: Rng(seed), bad, flying: vec![], now: T0 }
    }
    /// 两个节点之间跑到 until，或者 stop 成立。
    fn run(&mut self, n: &mut [Node; 2], until: f64, stop: impl Fn(&[Node; 2]) -> bool) {
        loop {
            let mut wake = until;
            for (i, node) in n.iter_mut().enumerate() {
                wake = wake.min(node.hs.poll(self.now));
                node.collect(self.now);
                for o in node.outputs() {
                    assert!(o.data.len() <= DATAGRAM_MAX);
                    let copies = 1 + (self.rng.unit() < self.bad.twice) as usize;
                    for _ in 0..copies {
                        if self.rng.unit() < self.bad.loss {
                            continue;
                        }
                        let mut data = o.data.clone();
                        if self.rng.unit() < self.bad.tamper {
                            let at = self.rng.below(data.len() as u64) as usize;
                            data[at] ^= 1 << self.rng.below(8);
                        }
                        self.flying.push((self.now + 0.02 + self.bad.jitter * self.rng.unit(), 1 - i, i as u8, data));
                    }
                }
            }
            if stop(n) {
                return;
            }
            let first = (0..self.flying.len()).min_by(|&a, &b| self.flying[a].0.total_cmp(&self.flying[b].0));
            match first {
                Some(i) if self.flying[i].0 <= wake => {
                    let (t, to, from, mut data) = self.flying.swap_remove(i);
                    self.now = self.now.max(t);
                    n[to].receive(self.now, from, &mut data);
                }
                _ if wake >= until => return,
                _ => self.now = wake,
            }
        }
    }
}

/// 两端对 `n[i]` 发起的最近一次握手看法一致，会话确实能互通。响应方因此变为已确认。
fn pair(n: &mut [Node; 2], i: usize) {
    let [a, b] = n;
    let (a, b) = if i == 0 { (a, b) } else { (b, a) };
    let x = a.done.last_mut().unwrap();
    let y = b.done.iter_mut().find(|e| e.h2 == x.h2).expect("响应方有同一次握手的记录");
    assert!(x.initiator && !y.initiator && x.session.initiator && !y.session.initiator);
    assert_eq!((x.peer, y.peer), (b.id.id(), a.id.id()));
    assert_eq!((x.resumed, &x.nok), (y.resumed, &y.nok));
    assert_eq!((x.boot, x.peer_boot), (y.peer_boot, y.boot));
    assert!(x.boot != 0 && y.boot != 0);
    let (x, y) = (&mut x.session, &mut y.session);
    assert_eq!((x.peer, y.peer), (b.id.id(), a.id.id()));
    assert_eq!((x.local, x.remote), (y.remote, y.local));
    assert_eq!((x.start[0], x.start[1]), (y.start[1], y.start[0]));
    assert!(x.confirmed && !y.confirmed);
    let talk = |from: &mut Session, to: &mut Session, class: u8| {
        let pn = (from.start[0][class as usize] as u64) << 22 | 5;
        let mut d = [0; 29];
        from.seal(class, pn, b"hello", &mut d);
        assert_eq!(to.open(class, pn, &mut d), Some(5));
        assert_eq!(&d[8..13], b"hello");
    };
    for class in 0..2 {
        talk(x, y, class);
        talk(y, x, class);
    }
    assert!(y.confirmed);
}

/// 期望值由另一份按 design.md 独立写成的 Python 实现给出。
#[test]
fn schedule_vectors() {
    let hex = |k: &[u8]| k.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let ct_s = [8; kem::CIPHERTEXT];
    let h0 = first_hash(&NetworkId([4; 16]), &[7; kem::PUBLIC]);
    let (chain, k1, h1) = first_keys(&h0, &Key([9; 32]), &ct_s);
    assert_eq!(h1, hash(&[&h0, &ct_s]));
    assert_eq!(hex(&k1.0), "5142adfec0f9adda4f628f4b6becca371fa1362f7f6b5f7d4efccf9353dd3f5c");
    let h2 = second_hash(&h0, &ct_s, &[10; 1271], &[11; kem::PUBLIC], &[12; 1088], &[13; 1088]);
    assert_eq!(hex(&h2), "8556904d58e4342c4f1b708501008b66ce31c516ccd14c46da766e606448974d");
    for (psk, k, root) in [
        (None, "8ebb09ca91cc5292f43e4096ea3bebc3daa72e5420c86bca557408f8ef48da2d", "81ca39129798fded6e07f73b60e4e4669d89635d6398b41bf559d003f562e30a"),
        (
            Some(Key([16; 32])),
            "4eeb444d56066e3046f4be60581d9a0303222d2eb2fa577f0a46dbb2bd2f208e",
            "f89d1e047ad39e7661e01a7e22a5548875f9a2fd4ac3ae5e5e318e79fd3cd317",
        ),
    ] {
        let (chain, k2) = second_keys(&chain, &Key([14; 32]), &Key([15; 32]), psk.as_ref(), &h2);
        assert_eq!(hex(&k2.0), k);
        assert_eq!(hex(&kdf(&chain.0, "data", &[&h2, &[1], &[0]])), root);
    }
}
#[test]
fn clean_network_takes_one_round_trip() {
    for ciphers in [[Cipher::Aes, Cipher::Aes], [Cipher::Aes, Cipher::ChaCha], [Cipher::ChaCha, Cipher::Aes], [Cipher::ChaCha; 2]] {
        let mut n = nodes(ciphers, &[NOK]);
        let [a, b] = &mut n;
        let h = a.start(T0, b, |t| t.rtt = Some(0.1));
        assert_eq!(a.start(T0, b, |_| {}), h, "不重复发起");
        assert!(a.hs.index_used(*a.book.used.borrow().iter().next().unwrap()));
        let mut net = Net::new(1, Bad::default());
        net.run(&mut n, T0 + 5.0, |_| false);
        pair(&mut n, 0);
        assert!(n[0].done.len() == 1 && n[1].done.len() == 1 && n[0].failed.is_empty());
        let e = &n[0].done[0];
        assert!((e.rtt.unwrap() - 0.04).abs() < 1e-6 && e.number == h && e.from == 1 && !e.resumed);
        assert_eq!((e.session.cipher, n[1].done[0].session.cipher), (ciphers[1], ciphers[0]));
        assert_eq!((n[1].done[0].peer_time, e.peer_time), (unix(T0), unix(T0 + 0.02)));
        assert_eq!(n[1].done[0].peer_kem[..], n[0].id.kem_public()[..]);
        // 之后什么都不剩，也不再要求醒来。
        assert_eq!(n[0].hs.poll(T0 + 50.0), f64::INFINITY);
        assert_eq!(n[1].hs.poll(T0 + 50.0), f64::INFINITY);
        assert!(n[1].hs.pending.is_empty() && n[1].hs.answers.is_empty());
    }
}

/// 丢包、乱序、重复、篡改随机组合，最终都成功，两端密钥一致。
#[test]
fn bad_networks() {
    let mut slowest: f64 = 0.0;
    for seed in 0..150 {
        let mut rng = Rng(seed);
        let bad = Bad { loss: rng.range(0.0, 0.35), twice: rng.range(0.0, 0.5), tamper: rng.range(0.0, 0.1), jitter: rng.range(0.0, 0.3) };
        let mut n = nodes([Cipher::Aes, Cipher::best()], &[NOK]);
        let [a, b] = &mut n;
        a.start(T0, b, |t| t.lossy = bad.loss > 0.1);
        let mut net = Net::new(seed, bad);
        net.run(&mut n, T0 + 40.0, |n| !n[0].done.is_empty());
        assert!(n[0].failed.is_empty() && n[0].done.len() == 1, "种子 {seed}");
        slowest = slowest.max(net.now - T0);
        pair(&mut n, 0);
        // 重复和补发不会让响应方重复计算。
        assert_eq!(n[1].done.len(), 1, "种子 {seed}");
    }
    assert!(slowest > 0.5, "网络应当坏到需要重发");
}

#[test]
fn resumes_only_when_both_agree() {
    let (ba, bb) = (111, 222);
    // 两端的启动号记录、纪元；期望是否接续。
    let cases = [
        (Some((ba, bb, [3, 1])), Some((bb, ba, [7, 0])), true),
        (Some((ba, bb, [3, 1])), Some((bb, 999, [7, 0])), false), // 发起方重启过，响应方不知道
        (Some((ba, 888, [3, 1])), Some((bb, ba, [7, 0])), false), // 响应方重启过
        (Some((ba, bb, [3, 1])), None, false),
        (None, Some((bb, ba, [7, 0])), false),
        (None, None, false),
        (Some((ba, bb, [EPOCH_LAST, 1])), Some((bb, ba, [7, 0])), false), // 包号快用完
        (Some((ba, bb, [3, 1])), Some((bb, ba, [7, EPOCH_LAST])), false),
        (Some((ba, bb, [EPOCH_LAST - 1, 1])), Some((bb, ba, [7, 0])), true),
    ];
    for (i, (la, lb, want)) in cases.into_iter().enumerate() {
        let link = |x: Option<(u64, u64, [u32; 2])>| x.map(|(boot, peer_boot, epochs)| LinkState { boot, peer_boot, epochs });
        let mut n = nodes([Cipher::Aes; 2], &[NOK]);
        let [a, b] = &mut n;
        a.peer(b).link = link(la);
        b.peer(a).link = link(lb);
        a.start(T0, b, |_| {});
        Net::new(1, Bad::default()).run(&mut n, T0 + 1.0, |n| !n[0].done.is_empty());
        pair(&mut n, 0);
        let (x, y) = (&n[0].done[0], &n[1].done[0]);
        assert_eq!(x.resumed, want, "情形 {i}");
        let (sa, sb) = if want { (la.unwrap().2, lb.unwrap().2) } else { ([0; 2], [0; 2]) };
        assert_eq!(x.session.start, [sa, sb]);
        if let Some(l) = la {
            assert_eq!(x.boot, l.0, "发起方的启动号在 M1 里已经报出，新链路也要用它");
        }
        if want {
            assert_eq!((y.boot, y.peer_boot), (bb, ba));
        } else {
            assert!(y.boot != bb, "响应方重新开始时换新的启动号");
        }
    }
}
#[test]
fn link_replaced_meanwhile() {
    let mut n = nodes([Cipher::Aes; 2], &[NOK]);
    let [a, b] = &mut n;
    a.peer(b).link = Some(LinkState { boot: 1, peer_boot: 2, epochs: [0; 2] });
    b.peer(a).link = Some(LinkState { boot: 2, peer_boot: 1, epochs: [0; 2] });
    a.start(T0, b, |_| {});
    a.peer(b).link = Some(LinkState { boot: 1, peer_boot: 5, epochs: [0; 2] });
    Net::new(1, Bad::default()).run(&mut n, T0 + 1.0, |_| false);
    assert!(n[0].done.is_empty() && n[0].failed.len() == 1);
}

/// 接续后包号跨过纪元边界，新旧会话交替时都能解开。
#[test]
fn epoch_crossing_after_resume() {
    const E: u64 = 1 << 22;
    let mut n = nodes([Cipher::Aes; 2], &[NOK]);
    let [a, b] = &mut n;
    a.peer(b).link = Some(LinkState { boot: 1, peer_boot: 2, epochs: [((9 * E - 3) >> 22) as u32, 0] });
    b.peer(a).link = Some(LinkState { boot: 2, peer_boot: 1, epochs: [0; 2] });
    a.start(T0, b, |_| {});
    Net::new(1, Bad::default()).run(&mut n, T0 + 1.0, |n| !n[0].done.is_empty());
    let (tx, rx) = {
        let [a, b] = &mut n;
        (&mut a.done[0].session, &mut b.done[0].session)
    };
    let mut replay = crate::Replay::new();
    let mut packets: Vec<(u64, Vec<u8>)> = (9 * E - 3..9 * E + 3)
        .map(|pn| {
            let mut d = vec![0; 30];
            tx.seal(0, pn, &pn.to_be_bytes()[2..], &mut d);
            (pn, d)
        })
        .collect();
    packets.swap(1, 4); // 边界两侧乱序
    for (pn, d) in &mut packets {
        assert!(rx.expects(0, *pn) && replay.fresh(0, *pn));
        assert_eq!(rx.open(0, *pn, d), Some(6));
        replay.mark(0, *pn);
        assert_eq!(d[8..14], pn.to_be_bytes()[2..]);
        assert!(!replay.fresh(0, *pn));
    }
    assert_eq!((tx.epochs()[0], rx.epochs()[1]), ([9, 0], [9, 0]));
}

/// 一轮里只到了一片：重发后成功，但不能把等待的时间当成往返时间；补发的应答一轮只有一份。
/// 不能全丢：下一轮只有 k 个冗余符号，约有 1/255 的可能线性相关，还要再等一轮。
#[test]
fn first_round_lost() {
    let [mut a, mut b] = nodes([Cipher::Aes; 2], &[NOK]);
    a.start(T0, &b, |t| t.rtt = Some(0.1));
    let first = a.outputs();
    let now = T0 + 0.5;
    a.hs.poll(now);
    let m2 = deliver(now, 1, &[&first[..1], &a.outputs()].concat(), &mut b);
    assert_eq!(b.done.len(), 1);
    // M2 也只到了一片，再来一轮。
    deliver(now + 0.1, 2, &m2[..1], &mut a);
    a.hs.poll(now + 1.0);
    let round = a.outputs();
    let again = deliver(now + 1.0, 1, &round, &mut b);
    assert!(round.len() == a.hs.attempts[0].send.k() && again.len() == b.hs.answers[0].send.k());
    assert!(again.iter().all(|o| m2.iter().all(|p| p.data != o.data)));
    deliver(now + 1.1, 2, &again, &mut a);
    assert!(a.done[0].rtt.is_none() && b.done.len() == 1);
    pair(&mut [a, b], 0);
}
/// 系统时间没有前进，甚至倒退，后一次握手的时间戳仍然更大。
#[test]
fn clock_stands_still() {
    let [mut a, mut b] = nodes([Cipher::Aes; 2], &[NOK]);
    for back in [0, 0, 5000] {
        a.hs.start(T0, UNIX - back, Target::new(b.id.id(), Cipher::Aes), &a.book);
        let m2 = deliver(T0, 1, &a.outputs(), &mut b);
        deliver(T0, 1, &m2, &mut a);
        let e = b.done.pop().expect("应当接受");
        assert!(a.done.pop().is_some() && e.peer_time > b.peer(&a).last_time);
        b.peer(&a).last_time = e.peer_time;
    }
}
#[test]
fn never_talks_to_itself() {
    let mut a = Node::new(Cipher::Aes, &[NOK]);
    let own = Peer { kem: Some(Box::new(*a.id.kem_public())), ..Peer::default() };
    a.book.peers.insert(a.id.id(), own);
    a.hs.start(T0, UNIX, Target::new(a.id.id(), Cipher::Aes), &a.book);
    let list = a.outputs();
    assert!(deliver(T0, 1, &list, &mut a).is_empty() && a.done.is_empty());
}

/// 双方同时发起：NodeID 较大的一方成为发起方，只留下一次握手。
#[test]
fn simultaneous_start() {
    for seed in 0..20 {
        let mut n = nodes([Cipher::Aes; 2], &[NOK]);
        let mut rng = Rng(seed);
        let [a, b] = &mut n;
        a.start(T0, b, |t| t.rtt = Some(0.04));
        b.start(T0 + 0.01 * rng.unit(), a, |t| t.rtt = Some(0.04));
        let big = (n[1].id.id() > n[0].id.id()) as usize;
        let mut net = Net::new(seed, Bad { jitter: 0.02, ..Bad::default() });
        net.run(&mut n, T0 + 1.5, |n| !n[big].done.is_empty());
        assert_eq!((n[big].done.len(), n[1 - big].done.len()), (1, 1), "种子 {seed}");
        pair(&mut n, big);
        // 较小的一方让路之后，确认了会话就取消自己的。
        let id = n[big].id.id();
        let small = &mut n[1 - big];
        small.book.peers.get_mut(&id).unwrap().last_time = small.done[0].peer_time;
        small.hs.cancel(&id);
        net.run(&mut n, T0 + 60.0, |_| false);
        assert!(n.iter().all(|x| x.done.len() == 1 && x.failed.is_empty()));
    }
}
/// 较大一方的 M1 到不了对方时，它只在开头 2 秒内不理会对方，之后仍能连上。
#[test]
fn simultaneous_start_one_way_blocked() {
    let mut n = nodes([Cipher::Aes; 2], &[NOK]);
    if n[0].id.id() > n[1].id.id() {
        n.swap(0, 1);
    }
    let [small, big] = &mut n;
    let mut now = T0;
    small.start(now, big, |_| {});
    big.start(now, small, |_| {});
    while big.done.is_empty() {
        now += 0.01;
        small.hs.poll(now);
        big.hs.poll(now);
        for mut o in small.outputs() {
            big.receive(now, 7, &mut o.data);
        }
        assert!(now < T0 + 15.0);
        assert!(big.done.is_empty() || now >= T0 + PRECEDENCE);
        if big.done.is_empty() {
            big.outputs();
        }
    }
}

#[test]
fn needkey_and_getkey() {
    for seed in 0..12 {
        let bad = Bad { loss: 0.02 * seed as f64, jitter: 0.05, ..Bad::default() };
        // 响应方只有发起方公钥的散列。
        let mut n = nodes([Cipher::ChaCha, Cipher::Aes], &[NOK]);
        let [a, b] = &mut n;
        *b.peer(a) = Peer { kem_hash: Some(hash(&[a.id.kem_public()])), ..Peer::default() };
        // 发起方连对方的公钥也没有。
        if seed % 2 == 1 {
            a.peer(b).kem = None;
        }
        a.start(T0, b, |_| {});
        Net::new(seed, bad).run(&mut n, T0 + 40.0, |n| !n[0].done.is_empty());
        assert_eq!((n[0].needed, n[0].keys, n[1].done.len()), (1, seed as usize % 2, 1), "种子 {seed}");
        pair(&mut n, 0);
    }
}
#[test]
fn attached_key_must_match_record() {
    let mut n = nodes([Cipher::Aes; 2], &[NOK]);
    let [a, b] = &mut n;
    *b.peer(a) = Peer { kem_hash: Some([9; 32]), ..Peer::default() };
    a.start(T0, b, |t| t.attach_key = true);
    Net::new(1, Bad::default()).run(&mut n, T0 + 40.0, |_| false);
    assert!(n[1].done.is_empty() && n[0].done.is_empty());
    assert_eq!(n[0].failed.len(), 1);
}

/// 加入网络：只有加入密钥和控制器的编号。
#[test]
fn join() {
    let join = Key([8; 32]);
    let mut ctl = Node::new(Cipher::Aes, &[NOK, Key([2; 32]), join.clone()]);
    ctl.book.join = Some(join.clone());
    let mut dev = Node::new(Cipher::ChaCha, std::slice::from_ref(&join));
    dev.book.peers.insert(ctl.id.id(), Peer::default());
    let mut n = [dev, ctl];
    let [dev, ctl] = &mut n;
    dev.start(T0, ctl, |t| {
        t.nok = Some(join.clone());
        t.attach_key = true;
    });
    Net::new(5, Bad { loss: 0.1, ..Bad::default() }).run(&mut n, T0 + 40.0, |n| !n[0].done.is_empty());
    pair(&mut n, 0);
    let e = &n[1].done[0];
    assert!(e.nok == join && e.peer == n[0].id.id() && e.peer_kem[..] == n[0].id.kem_public()[..]);
    assert_eq!((n[0].keys, n[0].needed), (1, 0));

    // 同一设备改用 NOK 来，不在名单上，不予理会。
    let [dev, ctl] = &mut n;
    dev.hs.set_noks(&[NOK]);
    ctl.done.clear();
    dev.start(T0 + 50.0, ctl, |t| t.attach_key = true);
    let mut net = Net::new(5, Bad::default());
    net.now = T0 + 50.0;
    net.run(&mut n, T0 + 90.0, |_| false);
    assert!(n[1].done.is_empty() && n[0].failed.len() == 1);
}

/// 对端还在用旧 NOK；两把都认，应答用收到时的那一把。
#[test]
fn old_nok_still_works() {
    let (old, new) = (Key([1; 32]), Key([2; 32]));
    let mut n = nodes([Cipher::Aes; 2], &[new.clone(), old.clone()]);
    n[0].hs.set_noks(std::slice::from_ref(&old));
    let [a, b] = &mut n;
    a.start(T0, b, |_| {});
    Net::new(1, Bad::default()).run(&mut n, T0 + 1.0, |n| !n[0].done.is_empty());
    pair(&mut n, 0);
    assert!(n[0].done[0].nok == old && n[1].done[0].nok == old);
    // 换到新的之后，会话包的头用新的掩码，两端都认得。
    let mut a = n[0].done.remove(0).session;
    a.set_nok(&new);
    let mut d = [0; 40];
    a.seal(0, 9, &[7; 16], &mut d);
    let h = n[1].hs.header(&d, |h| *h == Header::Session { index: a.remote, class: 0, pn: 9 });
    assert_eq!(h, Some(Header::Session { index: a.remote, class: 0, pn: 9 }));
}

/// 过期的 NOK 只用来认现存会话的包头：拿着它的人发起的握手得不到任何回音。
#[test]
fn expired_nok_only_marks_sessions() {
    let (old, new) = (Key([1; 32]), Key([2; 32]));
    let mut n = nodes([Cipher::Aes; 2], std::slice::from_ref(&old));
    let [a, b] = &mut n;
    a.start(T0, b, |_| {});
    Net::new(1, Bad::default()).run(&mut n, T0 + 1.0, |n| !n[0].done.is_empty());
    pair(&mut n, 0);
    let mut s = n[0].done.remove(0).session;
    n[1].done.clear();
    n[1].hs.set_noks(std::slice::from_ref(&new));
    n[1].hs.keep_noks(&[old.clone(), new.clone()]);
    let mut d = [0; 40];
    s.seal(0, 9, &[7; 16], &mut d);
    assert!(n[1].hs.header(&d, |h| matches!(h, Header::Session { index, .. } if *index == s.remote)).is_some());
    let sent = n[1].sent;
    let [a, b] = &mut n;
    a.start(T0 + 50.0, b, |_| {});
    let mut net = Net::new(1, Bad::default());
    net.now = T0 + 50.0;
    net.run(&mut n, T0 + 95.0, |_| false);
    assert!(n[1].done.is_empty() && n[1].sent == sent && n[0].failed.len() == 1);
    // 反过来，持旧密钥的一方仍认得用新密钥发来的。
    n[0].hs.set_noks(&[new, old]);
    let [a, b] = &mut n;
    b.start(T0 + 100.0, a, |_| {});
    net.now = T0 + 100.0;
    net.run(&mut n, T0 + 140.0, |n| !n[1].done.is_empty());
    assert_eq!(n[1].done.len(), 1);
}

#[test]
fn psk_must_match() {
    for same in [true, false] {
        let mut n = nodes([Cipher::Aes; 2], &[NOK]);
        let [a, b] = &mut n;
        a.peer(b).psk = Some(Key([6; 32]));
        b.peer(a).psk = same.then_some(Key([6; 32]));
        a.start(T0, b, |_| {});
        Net::new(1, Bad::default()).run(&mut n, T0 + 40.0, |n| !n[0].done.is_empty());
        assert_eq!(n[0].done.len(), same as usize);
    }
}

#[test]
fn gives_up_with_backoff() {
    for seed in 0..10 {
        let mut n = nodes([Cipher::Aes; 2], &[NOK]);
        let [a, b] = &mut n;
        let h = a.start(T0, b, |t| t.rtt = Some(0.1));
        let mut net = Net::new(seed, Bad { loss: 1.0, ..Bad::default() });
        net.run(&mut n, T0 + 100.0, |_| false);
        let [(t, number)] = n[0].failed[..] else { panic!("应当恰好失败一次") };
        assert!(number == h && (t - T0 - GIVE_UP).abs() < 1e-6);
        assert!((10_000..80_000).contains(&n[0].sent), "共发出 {} 字节", n[0].sent);
        assert_eq!(n[0].hs.poll(net.now), f64::INFINITY);
    }
    // 不认识的对端、坏公钥立即失败。
    let [mut a, b] = nodes([Cipher::Aes; 2], &[NOK]);
    a.peer(&b).kem = Some(Box::new([0xff; kem::PUBLIC]));
    a.start(T0, &b, |_| {});
    a.book.peers.clear();
    a.start(T0, &b, |_| {});
    a.hs.set_noks(&[]);
    a.start(T0, &b, |_| {});
    a.collect(T0);
    assert!(a.failed.len() == 3 && a.outputs().is_empty());
}

/// 把 a 发出的数据报全部交给 b，再把 b 的应答取出来。
fn deliver(now: f64, from: u8, list: &[Out], b: &mut Node) -> Vec<Out> {
    for o in list {
        b.receive(now, from, &mut o.data.clone());
    }
    b.outputs()
}

#[test]
fn cookie_under_load() {
    let mut n = nodes([Cipher::ChaCha, Cipher::ChaCha], &[NOK]);
    let [a, b] = &mut n;
    b.hs.load.since = T0;
    b.hs.load.total = LOAD_FREE;
    a.start(T0, b, |_| {});
    let first = a.outputs();
    let ask = deliver(T0 + 0.1, 3, &first, b);
    assert!(b.done.is_empty() && !ask.is_empty() && ask.iter().all(|o| o.to == To::Addr(3)));
    assert!(3 * b.got >= b.sent);
    for o in &ask {
        a.receive(T0 + 0.1, 9, &mut o.data.clone());
    }
    let again: Vec<_> = std::iter::from_fn(|| a.hs.output()).collect();
    assert!(!again.is_empty() && again.iter().all(|o| o.to == To::Addr(9)), "cookie 只对这个地址有效");
    let seal = || again.iter().cloned().map(wire).collect::<Vec<Out>>();
    // 从别的地址来，cookie 无效。
    assert!(!deliver(T0 + 0.2, 4, &seal(), b).is_empty() && b.done.is_empty());
    let reply = deliver(T0 + 0.2, 3, &seal(), b);
    assert_eq!(b.done.len(), 1);
    deliver(T0 + 0.2, 9, &reply, a);
    pair(&mut n, 0);

    // cookie 过期、被改动都不认；每个地址有上限，总数也有上限。
    let key = Key([1; 32]);
    let good = make_cookie(&key, slot(T0), 3u8);
    assert!(check_cookie(&key, T0, 3u8, &good) && check_cookie(&key, T0 + 59.0, 3u8, &good));
    assert!(!check_cookie(&key, T0 + 121.0, 3u8, &good) && !check_cookie(&key, T0, 2u8, &good));
    assert!(!check_cookie(&key, T0, 3u8, &good[1..]) && !check_cookie(&key, T0, 3u8, &[]));
    let mut load = Load { since: 0.0, total: 0, by: HashMap::new() };
    let mut yes = |from: u32, proven| matches!(load.admit(0.5, from, || proven), Admit::Yes);
    assert_eq!((0..200).filter(|_| yes(1, false)).count() as u32, LOAD_FREE);
    assert_eq!((0..200).filter(|_| yes(1, true)).count() as u32, LOAD_EACH);
    assert_eq!((0..2000).filter(|&i| yes(i, true)).count() as u32, LOAD_MOST - LOAD_FREE - LOAD_EACH);
}

/// 地址未验证之前，发出的不超过收到的 3 倍。
#[test]
fn no_amplification() {
    for seed in 0..40 {
        let mut rng = Rng(seed);
        let mut n = nodes([Cipher::Aes; 2], &[NOK]);
        let [a, b] = &mut n;
        if seed % 2 == 0 {
            a.peer(b).kem = None;
        }
        a.start(T0, b, |_| {});
        let mut all = vec![];
        for round in 0..6 {
            let mut list: Vec<_> = a.outputs();
            list.retain(|_| rng.below(4) > 0);
            all.extend(list.iter().cloned());
            let now = T0 + 10.0 * round as f64 / 2.0;
            for o in list {
                b.receive(now, 1, &mut o.data.clone());
                b.outputs();
                assert!(b.sent <= 3 * b.got, "种子 {seed}：收到 {}，发出 {}", b.got, b.sent);
            }
            a.hs.poll(now + 5.0);
        }
        assert!(b.sent > 0);
        // 原样重放不会引出更多应答。
        let before = b.sent;
        for o in all.iter().cycle().take(500) {
            b.receive(T0 + 25.5, 1, &mut o.data.clone());
        }
        b.outputs();
        assert_eq!(b.sent, before);
    }
}

/// 恶意成员持有 NOK 和双方的公钥，冒充 a 向 b 发 M1。
#[test]
fn forged_identity_does_no_harm() {
    let [mut a, mut b] = nodes([Cipher::Aes; 2], &[NOK]);
    // 冒充者：用自己的私钥，但自称是 a，时间戳取最大。
    let mut evil = Node::new(Cipher::Aes, &[NOK]);
    evil.knows(&b);
    let forged = |evil: &mut Node, b: &Node, a: &Node, now: f64| {
        let claim = Identity::from_seed(evil.id.seed());
        let mut hs = Handshaker::<u8>::new(Arc::new(claim.pretend(a.id.id())), NetworkId([4; 16]), Cipher::Aes);
        hs.set_noks(&[NOK]);
        hs.clock = u64::MAX - 5;
        hs.start(now, u64::MAX, Target::new(b.id.id(), Cipher::Aes), &evil.book);
        std::iter::from_fn(move || hs.output()).map(wire).collect::<Vec<_>>()
    };
    // b 也正在向 a 发起。
    b.start(T0, &a, |t| t.rtt = Some(0.04));
    let list = forged(&mut evil, &b, &a, T0);
    let mut now = T0 + PRECEDENCE + 0.1;
    let reply = deliver(now, 66, &list, &mut b);
    assert!(b.done.len() == 1 && !b.done[0].session.confirmed && b.done[0].peer_time > u64::MAX / 2);
    assert!(b.failed.is_empty() && !b.hs.attempts.is_empty(), "自己的握手不受影响");
    // 冒充者解不开 M2（它没有 a 的私钥）。
    assert!(!reply.is_empty() && deliver(now, 9, &reply, &mut evil).is_empty() && evil.done.is_empty());

    // 真正的 a 照样能连上：上层只在确认之后才记录时间戳。
    b.outputs();
    b.done.clear();
    for _ in 0..10 {
        deliver(now, 66, &forged(&mut evil, &b, &a, now), &mut b);
        now += 0.3;
    }
    // b 的重发只被推迟过一次。
    b.hs.poll(now);
    assert!(b.outputs().iter().any(|o| matches!(o.to, To::All(_))), "冒充者不能让 b 一直不重发");
    b.done.clear();
    b.hs.cancel(&a.id.id());
    a.start(now, &b, |_| {});
    let m1 = a.outputs();
    let m2 = deliver(now, 1, &m1, &mut b);
    deliver(now, 2, &m2, &mut a);
    let mut n = [a, b];
    pair(&mut n, 0);
    let [a, b] = &mut n;

    // 确认之后记录时间戳；重放旧的 M1 不再有反应，新的仍然可以。
    b.peer(a).last_time = b.done[0].peer_time;
    now += 100.0;
    b.hs.poll(now);
    b.done.clear();
    assert!(deliver(now, 1, &m1, b).is_empty() && deliver(now, 77, &m1, b).is_empty() && b.done.is_empty());
    a.done.clear();
    a.start(now, b, |_| {});
    let m2 = deliver(now, 1, &a.outputs(), b);
    deliver(now, 2, &m2, a);
    pair(&mut n, 0);
}

/// 恶意成员往握手里插入伪造的应答，合法的应答仍能完成握手。
#[test]
fn forged_responses() {
    for seed in 0..20 {
        let mut rng = Rng(seed);
        let mut n = nodes([Cipher::Aes; 2], &[NOK]);
        let [a, b] = &mut n;
        a.start(T0, b, |_| {});
        let m1 = a.outputs();
        let number = a.hs.attempts[0].send.number();
        let m2 = deliver(T0, 1, &m1, b);
        let route = Route { nok: NOK, to: a.id.id(), cipher: Cipher::Aes };
        let mut fakes = vec![];
        for len in [1, 2, 2177, 2224, 2224, 3000, 3137] {
            for first in 0..9 {
                let mut text: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
                text[0] = first;
                if first == COOKIE {
                    continue; // 能插入 cookie 的攻击者就在路径上，丢包同样能做到
                }
                let mut s = Sender::new(route.clone(), number, true, text);
                fakes.extend((0..s.k()).map(|_| Out { to: To::Addr(0), data: s.next().unwrap().seal() }));
            }
        }
        // 与真的混在一起到达，来自另一个地址。
        let mut all: Vec<(u8, Out)> = fakes.into_iter().map(|o| (66, o)).collect();
        let real = all.len() + m2.len();
        all.extend(m2.into_iter().map(|o| (2, o)));
        assert_eq!(all.len(), real);
        for i in (1..all.len()).rev() {
            all.swap(i, rng.below(i as u64 + 1) as usize);
        }
        // NEEDKEY 会让发起方重来；一并照常投递。
        for (from, o) in all {
            a.receive(T0 + 0.05, from, &mut o.data.clone());
        }
        let mut net = Net::new(seed, Bad::default());
        net.now = T0 + 0.05;
        net.run(&mut n, T0 + 20.0, |n| !n[0].done.is_empty());
        assert!(n[0].done.len() == 1 && n[0].failed.is_empty(), "种子 {seed}");
        pair(&mut n, 0);
    }
}

/// 假的公钥散列对不上，不予理会。伪造的 M2 再多，每轮也只计算有限的几个，下一轮仍能完成。
#[test]
fn forged_key_and_m2_flood() {
    let [mut a, mut b] = nodes([Cipher::Aes; 2], &[NOK]);
    let evil = Identity::generate();
    a.peer(&b).kem = None;
    a.start(T0, &b, |_| {});
    let ask = a.outputs();
    let send = |a: &mut Node, from: u8, route: Route, text: Vec<u8>| {
        let mut s = Sender::new(route, a.hs.attempts[0].send.number(), true, text);
        for _ in 0..s.k() {
            a.receive(T0, from, &mut s.next().unwrap().seal());
        }
    };
    let fake = [&[KEY][..], evil.kem_public(), b.id.dsa_public()].concat();
    send(&mut a, 6, Route::blind(&NOK), fake);
    assert!(a.keys == 0 && a.outputs().is_empty());
    let key = deliver(T0, 1, &ask, &mut b);
    let m1 = deliver(T0, 1, &key, &mut a);
    assert!(!m1.is_empty() && a.keys == 1);

    let route = Route { nok: NOK, to: a.id.id(), cipher: Cipher::Aes };
    for i in 0..FORGED_EACH * 3 {
        send(&mut a, 7, route.clone(), vec![M2; 2224]);
        assert_eq!(a.hs.attempts[0].forged.len(), FORGED_EACH.min(i + 1));
    }
    for i in 0..FORGED * 2 {
        send(&mut a, 10 + i as u8, route.clone(), vec![M2; 2224]);
    }
    assert_eq!(a.hs.attempts[0].forged.len(), FORGED);
    let m2 = deliver(T0, 1, &m1, &mut b);
    assert!(deliver(T0, 1, &m2, &mut a).is_empty() && a.done.is_empty());
    let now = T0 + 1.0;
    a.hs.poll(now);
    let m2 = deliver(now, 1, &a.outputs(), &mut b);
    deliver(now, 1, &m2, &mut a);
    pair(&mut [a, b], 0);
}

/// 两个来源的消息分片交错到达；同一条 M1 经两条路径到达时只算一次，两边都应答。
#[test]
fn interleaved_and_two_paths() {
    let mut b = Node::new(Cipher::Aes, &[NOK]);
    let mut others: Vec<Node> = (0..6).map(|_| Node::new(Cipher::Aes, &[NOK])).collect();
    let (mut mixed, mut again) = (vec![], vec![]);
    for (i, a) in others.iter_mut().enumerate() {
        a.knows(&b);
        b.knows(a);
        a.start(T0, &b, |_| {});
        for o in std::iter::from_fn(|| a.hs.output()) {
            if i == 2 {
                again.push(wire(o.clone()));
            }
            mixed.push((i as u8, wire(o)));
        }
    }
    let mut rng = Rng(3);
    for i in (1..mixed.len()).rev() {
        mixed.swap(i, rng.below(i as u64 + 1) as usize);
    }
    for (i, o) in &mixed {
        b.receive(T0, *i, &mut o.data.clone());
    }
    assert_eq!(b.done.len(), 6);
    b.outputs();
    let reply = deliver(T0 + 0.01, 100, &again, &mut b);
    assert!(b.done.len() == 6 && !reply.is_empty() && reply.iter().all(|o| o.to == To::Addr(100)));
    deliver(T0 + 0.02, 5, &reply, &mut others[2]);
    assert_eq!(others[2].done.len(), 1);
    let local = others[2].done[0].session.remote;
    assert!(b.done.iter().any(|e| e.session.local == local && e.h2 == others[2].done[0].h2));
}

/// a 发出的索取公钥的请求，指定分片数。
fn ask_key(a: &Node, route: &Route, number: u32, k: usize) -> Sender {
    let text = [&[GETKEY][..], &a.id.id().0, &UNIX.to_be_bytes()].concat();
    let room = DATAGRAM_MAX - OVERHEAD - text.len().div_ceil(k);
    Sender::build(route.clone(), number, false, text, k, (room - 64, room))
}

/// 大量伪造的分片塞不满内存，也不妨碍合法的握手。
#[test]
fn flood_of_fragments() {
    let mut n = nodes([Cipher::Aes; 2], &[NOK]);
    let [a, b] = &mut n;
    let route = Route { nok: NOK, to: b.id.id(), cipher: Cipher::Aes };
    let junk = |b: &mut Node, count: usize, addrs: u64| {
        for i in 0..count {
            let mut s = Sender::new(route.clone(), i as u32, false, vec![M1; 5000]);
            b.receive(T0, 10 + (i as u64 % addrs) as u8, &mut s.next().unwrap().seal());
        }
    };
    // 一个来源再多也只挤掉它自己的。
    let mut other = ask_key(a, &route, 7, 2);
    b.receive(T0, 200, &mut other.next().unwrap().seal());
    junk(b, 2000, 1);
    assert_eq!(b.hs.pending.len(), JOINTS_EACH + 1);
    b.receive(T0, 200, &mut other.next().unwrap().seal());
    assert!(b.hs.pending.len() == JOINTS_EACH && !b.outputs().is_empty());
    junk(b, 2000, 200);
    assert_eq!(b.hs.pending.len(), JOINTS);
    a.start(T0, b, |_| {});
    for o in a.outputs() {
        b.receive(T0, 1, &mut o.data.clone());
        junk(b, JOINTS / 7, 200);
    }
    assert_eq!(b.done.len(), 1);
    // 大量合法形式的索取请求，应答表也有上限。
    for i in 0..ANSWERS as u32 + 50 {
        let mut s = ask_key(a, &route, i, 1);
        b.receive(T0, 1, &mut s.next().unwrap().seal());
        b.outputs();
    }
    assert_eq!(b.hs.answers.len(), ANSWERS / 4 + 1, "索取公钥的再多，也不挤掉给 a 的 M2");
    assert_eq!(b.hs.poll(T0 + 1000.0), f64::INFINITY);
}

#[test]
fn punch_leaves_no_state() {
    let [mut a, mut b] = nodes([Cipher::ChaCha; 2], &[NOK]);
    for i in 0..50 {
        a.hs.punch(i, &b.id.id(), Cipher::ChaCha);
    }
    let list = a.outputs();
    assert!(list.len() == 50 && list[7].to == To::Addr(7));
    assert!(b.hs.header(&list[0].data, |_| false).is_some(), "认得出是发给自己的");
    assert!(deliver(T0, 1, &list, &mut b).is_empty() && b.hs.pending.is_empty() && b.hs.answers.is_empty());
}

/// 随机字节，以及改动过的合法消息（用真正的 NOK 重新加密，绕过外层认证）。
#[test]
fn fuzz() {
    let mut rng = Rng(77);
    let mut n = nodes([Cipher::Aes; 2], &[NOK]);
    let [a, b] = &mut n;
    a.start(T0, b, |t| t.attach_key = true);
    let m1 = a.hs.attempts[0].send.text().to_vec();
    let sent = a.outputs();
    let number = a.hs.attempts[0].send.number();
    deliver(T0, 1, &sent, b);
    let m2 = b.hs.answers[0].send.text().to_vec();
    b.outputs();
    for i in 0..60_000u64 {
        let mut d: Vec<u8> = (0..rng.below(120)).map(|_| rng.next() as u8).collect();
        let h = Header::Handshake {
            nok: rng.below(2) as usize,
            blind: rng.below(2) == 0,
            response: rng.below(2) == 0,
            number: if rng.below(2) == 0 { number } else { rng.below(1 << 24) as u32 },
            symbol: rng.next() as u8,
            k: rng.next() as u8,
        };
        for x in [&mut *a, &mut *b] {
            x.hs.header(&d, |_| false);
            x.hs.on_datagram(T0, UNIX, i as u8, h, &mut d, &x.book);
        }
    }
    a.collect(T0);
    b.collect(T0);
    assert!(a.outputs().is_empty() && b.outputs().is_empty() && a.done.is_empty() && b.done.len() == 1);
    for i in 0..4000u32 {
        let to_b = rng.below(2) == 0;
        let mut text = if to_b { m1.clone() } else { m2.clone() };
        match rng.below(4) {
            0 => text.truncate(1 + rng.below(text.len() as u64) as usize),
            1 => text.extend((0..rng.below(3000)).map(|_| 5)),
            2 => text[0] = rng.below(9) as u8,
            _ => {}
        }
        for _ in 0..rng.below(4) {
            let at = rng.below(text.len().min(40) as u64) as usize;
            text[at] = rng.next() as u8;
        }
        let (to, x) = if to_b { (b.id.id(), &mut *b) } else { (a.id.id(), &mut *a) };
        let num = if to_b { i } else { x.hs.attempts.first().map_or(0, |a| a.send.number()) };
        let mut s = Sender::new(Route { nok: NOK, to, cipher: Cipher::Aes }, num, !to_b, text);
        for _ in 0..s.k() {
            x.receive(T0 + i as f64 * 0.001, rng.next() as u8, &mut s.next().unwrap().seal());
        }
        x.outputs();
    }
    // 被这样折腾之后仍能正常握手。
    let now = T0 + 100.0;
    a.hs.poll(now);
    b.hs.poll(now);
    a.collect(now);
    a.outputs();
    a.done.clear();
    b.done.clear();
    a.start(now, b, |_| {});
    let reply = deliver(now, 1, &a.outputs(), b);
    deliver(now, 1, &reply, a);
    pair(&mut n, 0);
}

/// c1 的明文里每个字段都可以被恶意成员任意填写。
#[test]
fn hostile_m1_fields() {
    let mut rng = Rng(8);
    let mut n = nodes([Cipher::Aes; 2], &[NOK]);
    let [a, b] = &mut n;
    b.peer(a).link = Some(LinkState { boot: 2, peer_boot: 1, epochs: [0; 2] });
    let mut ok = 0;
    for i in 0..600u32 {
        let h0 = first_hash(&NetworkId([4; 16]), b.id.kem_public());
        let (ct, ss) = a.id.encap(b.id.kem_public()).unwrap();
        let (_, k1, h1) = first_keys(&h0, &ss, &ct);
        let mut plain = a.id.ephemeral().1.to_vec();
        plain.extend(a.id.id().0);
        plain.extend(5u64.to_be_bytes());
        plain.extend([0, 0, 9]);
        plain.extend(1u64.to_be_bytes());
        plain.extend(2u64.to_be_bytes());
        plain.extend([0; 12]);
        let at = kem::PUBLIC + 32;
        for _ in 0..rng.below(4) {
            let j = at + rng.below((plain.len() - at) as u64) as usize;
            plain[j] = [0, 0xff, rng.next() as u8][rng.below(3) as usize];
        }
        match rng.below(10) {
            0 => plain.truncate(rng.below(plain.len() as u64) as usize),
            1 => plain.extend(a.id.kem_public()),
            2 => plain[..200].fill(0xff),
            _ => {}
        }
        let mut text = [&[M1, 0][..], &ct].concat();
        seal_append(Cipher::Aes, &k1, &h1, &plain, &mut text);
        let mut s = Sender::new(Route { nok: NOK, to: b.id.id(), cipher: Cipher::Aes }, i, false, text);
        for _ in 0..s.k() {
            b.receive(T0 + i as f64 * 0.1, 1, &mut s.next().unwrap().seal());
        }
        b.outputs();
        for mut e in b.done.drain(..) {
            ok += 1;
            assert!((1..INDEX_LIMIT).contains(&e.session.remote));
            // 起始纪元是对方说的，再大也不能让我们算个没完。
            let pn = (e.session.start[1][0] as u64 + 1) << 22;
            assert!(e.session.open(0, pn, &mut [0; 40]).is_none());
            e.session.seal(1, 5, b"x", &mut [0; 25]);
        }
    }
    assert!(ok > 100, "{ok}");
}

/// 各字节位置都没有固定值或偏斜：4,096 个数据报，逐位置做卡方检验。
fn worst_chi2(list: &[Vec<u8>], from_end: bool) -> f64 {
    let shortest = list.iter().map(|d| d.len()).min().unwrap();
    let mut worst: f64 = 0.0;
    for i in 0..shortest {
        let mut count = [0u32; 256];
        for d in list {
            count[d[if from_end { d.len() - 1 - i } else { i }] as usize] += 1;
        }
        let want = list.len() as f64 / 256.0;
        worst = worst.max(count.iter().map(|&c| (c as f64 - want).powi(2) / want).sum());
    }
    worst
}
#[test]
fn wire_bytes_look_uniform() {
    let [mut a, b] = nodes([Cipher::Aes; 2], &[NOK]);
    // 同一对节点之间的 M1、同一个握手号、各个符号。
    let mut wire = vec![];
    for i in 0..16 {
        a.start(T0 + i as f64, &b, |_| {});
        a.outputs();
        let send = &mut a.hs.attempts[0].send;
        *send = Sender::new(send.route().clone(), 5, false, send.text().to_vec());
        wire.extend(std::iter::from_fn(|| send.next()).map(|p| p.seal()));
        a.hs.cancel(&b.id.id());
    }
    // 小消息也一样。
    for _ in 0..300 {
        a.hs.punch(0, &b.id.id(), Cipher::Aes);
    }
    let small: Vec<Vec<u8>> = a.outputs().into_iter().map(|o| o.data).collect();
    assert_eq!(wire.len(), 4096);
    let lengths: HashSet<usize> = wire.iter().map(|d| d.len()).collect();
    assert!(lengths.len() > 100 && small.iter().map(|d| d.len()).collect::<HashSet<_>>().len() > 50);
    // 自由度 255：均值 255，标准差约 22.6。一两千个位置里的最大值一般不到 350。
    assert!(worst_chi2(&wire, false) < 400.0, "{}", worst_chi2(&wire, false));
    assert!(worst_chi2(&wire, true) < 400.0, "{}", worst_chi2(&wire, true));
    // 检验本身能发现问题：去掉头部掩码，就看得出固定的索引和分片数。
    let mask = mask_for(&NOK, &b.id.id(), Cipher::Aes);
    let bare: Vec<Vec<u8>> =
        wire.iter().map(|d| (u64::from_be_bytes(*d.first_chunk().unwrap()) ^ mask.mask(d.last_chunk().unwrap())).to_be_bytes().to_vec()).collect();
    assert!(worst_chi2(&bare, false) > 10_000.0);
    assert_eq!(bare[0][..5], head(0, 0, 5 << 16).to_be_bytes()[..5]);
    assert!(wire.iter().all(|d| d.len() > OVERHEAD));
}

/// 经中继的数据报有两个头，掩码出自同一把密钥、同一个标签。逐位置要均匀，两个头相互异或也要均匀。
#[test]
fn relayed_bytes_look_uniform() {
    for cipher in [Cipher::Aes, Cipher::ChaCha] {
        let mut n = nodes([cipher; 2], &[NOK]);
        let [a, b] = &mut n;
        a.start(T0, b, |_| {});
        let reply = deliver(T0, 1, &a.outputs(), b);
        deliver(T0, 1, &reply, a);
        let s = &mut a.done.last_mut().unwrap().session;
        let base = (s.start[0][0] as u64) << 22;
        let wire: Vec<Vec<u8>> = (0..4096u64)
            .map(|i| {
                let mut d = vec![0; 2 * HEAD + 64 + TAG];
                let body = [0; 64];
                s.seal(0, base + i, &body, &mut d[HEAD..]);
                let head = s.relay_head(77, i, d.last_chunk().unwrap());
                d[..HEAD].copy_from_slice(&head);
                d
            })
            .collect();
        let cross = |wire: &[Vec<u8>]| wire.iter().map(|d| (0..HEAD).map(|i| d[i] ^ d[i + HEAD]).collect()).collect::<Vec<Vec<u8>>>();
        assert!(worst_chi2(&wire, false) < 400.0, "{}", worst_chi2(&wire, false));
        assert!(worst_chi2(&cross(&wire), false) < 400.0, "{}", worst_chi2(&cross(&wire), false));
        // 两个头用同一段掩码的话，这个检验看得出来。
        let mask = mask_for(&NOK, &b.id.id(), cipher);
        let same: Vec<Vec<u8>> = (0u64..)
            .zip(&wire)
            .map(|(i, d)| {
                let h = head(77, 0, i) ^ mask.mask(d.last_chunk().unwrap());
                [&h.to_be_bytes(), &d[HEAD..]].concat()
            })
            .collect();
        assert!(worst_chi2(&same, false) < 400.0 && worst_chi2(&cross(&same), false) > 10_000.0);
    }
}

/// 路径上的人没有 NOK，但可以把录下的数据报从别处原样重放。不能引出任何应答，否则他就认出了本机。
#[test]
fn replay_by_outsider_is_silent() {
    let [mut a, mut b] = nodes([Cipher::Aes; 2], &[NOK]);
    a.peer(&b).kem = None;
    a.start(T0, &b, |_| {});
    let pieces = |a: &mut Node| std::iter::from_fn(|| a.hs.output()).collect::<Vec<_>>();
    let seal = |list: &[super::Out<u8>]| list.iter().cloned().map(wire).collect::<Vec<Out>>();
    let ask = pieces(&mut a);
    let (ask, late) = (seal(&ask), seal(&ask));
    let key = deliver(T0, 1, &ask, &mut b);
    let mut now = T0 + 0.05;
    for o in key {
        a.receive(now, 2, &mut o.data.clone());
    }
    let m1 = pieces(&mut a);
    let (m1, m1_late) = (seal(&m1), seal(&m1));
    let m2 = deliver(now, 1, &m1, &mut b);
    // 一字不差的数据报，马上从别处来也没有应答；同一条消息经另一条路径到达，是重新加密过的，照常应答。
    assert!(deliver(now, 99, &ask, &mut b).is_empty() && deliver(now, 99, &m1, &mut b).is_empty());
    assert!(!deliver(now + 0.5, 5, &late, &mut b).is_empty() && !deliver(now + 0.5, 6, &m1_late, &mut b).is_empty());
    deliver(now, 2, &m2, &mut a);
    assert!(a.done.len() == 1 && b.done.len() == 1);
    // 确认之后，时间戳也拦得住它们，本机重启、忘了见过哪些盐也一样。
    now += 3.0;
    b.peer(&a).last_time = b.done[0].peer_time;
    b.hs.cancel(&a.id.id());
    b.hs = Handshaker::new(b.id.clone(), NetworkId([4; 16]), Cipher::Aes);
    b.hs.set_noks(&[NOK]);
    assert!(deliver(now, 98, &m1, &mut b).is_empty() && deliver(now, 98, &ask, &mut b).is_empty());
    // 反复重放也不能触发 cookie。
    now += 100.0;
    b.hs.poll(now);
    for i in 0..LOAD_FREE as u8 * 3 {
        assert!(deliver(now, i, &m1, &mut b).is_empty() && deliver(now, i, &ask, &mut b).is_empty());
    }
    assert_eq!(b.done.len(), 1);
}

/// 中继看得到握手号，也持有 NOK。它伪造的应答不能妨碍走别的路径完成握手。
#[test]
fn hostile_relay_cannot_block() {
    let relay = 66;
    let fake = |a: &mut Node, now: f64, text: Vec<u8>| {
        let Some(number) = a.hs.attempts.first().map(|x| x.send.number()) else { return };
        let route = if text[0] == M2 { Route { nok: NOK, to: a.id.id(), cipher: Cipher::Aes } } else { Route::blind(&NOK) };
        let mut s = Sender::new(route, number, true, text);
        for _ in 0..s.k() {
            a.receive(now, relay, &mut s.next().unwrap().seal());
        }
    };
    for kind in [COOKIE, NEEDKEY, M2] {
        let [mut a, mut b] = nodes([Cipher::Aes; 2], &[NOK]);
        let mut now = T0;
        a.start(now, &b, |t| t.rtt = Some(0.1));
        while a.done.is_empty() && now < T0 + 5.0 {
            // 中继总是抢在真正的应答之前。只经直连到达 b。
            a.hs.poll(now);
            a.collect(now);
            assert!(a.failed.is_empty(), "不能因此放弃");
            let list = a.outputs();
            for _ in 0..2 * FORGED {
                fake(&mut a, now, vec![kind; if kind == M2 { 2224 } else { 17 }]);
            }
            let direct: Vec<_> = list.into_iter().filter(|o| o.to != To::Addr(relay)).collect();
            let m2 = deliver(now + 0.05, 1, &direct, &mut b);
            deliver(now + 0.1, 2, &m2, &mut a);
            now += 0.1;
        }
        assert_eq!(a.done.len(), 1, "类型 {kind}");
        pair(&mut [a, b], 0);
    }
}

/// 握手途中对端被移出名单，不得再建立会话。
#[test]
fn removed_while_connecting() {
    let [mut a, mut b] = nodes([Cipher::Aes; 2], &[NOK]);
    a.start(T0, &b, |_| {});
    let m2 = deliver(T0, 1, &a.outputs(), &mut b);
    a.book.peers.clear();
    deliver(T0, 2, &m2, &mut a);
    a.hs.poll(T0);
    a.collect(T0);
    assert!(a.done.is_empty() && a.failed.len() == 1 && a.hs.attempts.is_empty());
}

/// 握手拖得太久，期间包号已经跨过两个纪元：对端只肯超前一个，这样的会话一个包也送不到，不如重来。
#[test]
fn epoch_ran_away() {
    for (ahead, want) in [(0, true), (1, true), (2, false)] {
        let [mut a, mut b] = nodes([Cipher::Aes; 2], &[NOK]);
        a.peer(&b).link = Some(LinkState { boot: 1, peer_boot: 2, epochs: [3, 1] });
        b.peer(&a).link = Some(LinkState { boot: 2, peer_boot: 1, epochs: [0; 2] });
        a.start(T0, &b, |_| {});
        let m2 = deliver(T0, 1, &a.outputs(), &mut b);
        a.peer(&b).link = Some(LinkState { boot: 1, peer_boot: 2, epochs: [3 + ahead, 1] });
        deliver(T0, 2, &m2, &mut a);
        assert_eq!((a.done.len(), a.failed.len()), (want as usize, !want as usize), "超前 {ahead}");
        let (Some(x), y) = (a.done.first_mut(), &mut b.done[0]) else { continue };
        let pn = (3 + ahead as u64) << 22;
        let mut d = [0; 25];
        x.session.seal(0, pn, b"x", &mut d);
        assert_eq!(y.session.open(0, pn, &mut d), Some(1));
    }
}

/// 上层对一个对端的记录：在用的会话，以及对方发起、尚未确认的会话。会话以握手散列代表。
#[derive(Default)]
struct Upper {
    current: Option<[u8; 32]>,
    guests: Vec<Established<u8>>,
}
impl Upper {
    fn adopt(&mut self, x: &mut Node, e: Established<u8>) {
        x.book.peers.get_mut(&e.peer).unwrap().last_time = e.peer_time;
        x.hs.cancel(&e.peer);
        self.current = Some(e.h2);
    }
    /// 按 [`Established`] 所说的规则处理新的会话。
    fn settle(&mut self, x: &mut Node) {
        for e in std::mem::take(&mut x.done) {
            if !e.initiator {
                self.guests.push(e);
                continue;
            }
            if x.id.id() > e.peer {
                self.guests.clear();
            }
            self.adopt(x, e);
        }
    }
    /// 收到用某个会话加密的包。
    fn data(&mut self, x: &mut Node, h2: [u8; 32]) {
        if let Some(i) = self.guests.iter().position(|g| g.h2 == h2) {
            let e = self.guests.remove(i);
            self.adopt(x, e);
        }
    }
}
/// 两端先后发起，路上丢包：最后总是用同一个会话，不会各用各的，也不会都等着对方。
/// 若不管规则、谁后完成就用谁的，这里约有 1% 两端各用各的。
#[test]
fn both_ends_settle_on_one_session() {
    enum Wire {
        Handshake(Vec<u8>),
        Data([u8; 32]),
    }
    for seed in 0..200 {
        let mut rng = Rng(seed);
        let loss = rng.range(0.0, 0.4);
        let later = rng.range(0.0, 0.5);
        let mut n = nodes([Cipher::Aes; 2], &[NOK]);
        let mut up = [Upper::default(), Upper::default()];
        let mut flying: Vec<(f64, usize, Wire)> = vec![];
        for step in 0..1500 {
            let now = T0 + step as f64 * 0.01;
            while let Some(i) = flying.iter().position(|f| f.0 <= now) {
                let (_, to, wire) = flying.swap_remove(i);
                match wire {
                    Wire::Handshake(mut d) => n[to].receive(now, 1, &mut d),
                    Wire::Data(h2) => up[to].data(&mut n[to], h2),
                }
                up[to].settle(&mut n[to]);
            }
            for i in 0..2 {
                let peer = n[1 - i].id.id();
                let (x, u) = (&mut n[i], &mut up[i]);
                if u.current.is_none() && step == [0, (later * 100.0) as i32][i] {
                    let target = Target { rtt: Some(0.1), ..Target::new(peer, Cipher::Aes) };
                    x.hs.start(now, unix(now), target, &x.book);
                }
                x.hs.poll(now);
                x.collect(now);
                let packets = x.outputs().into_iter().map(|o| Wire::Handshake(o.data));
                for w in packets.chain(u.current.filter(|_| step % 10 == 5).map(Wire::Data)) {
                    if rng.unit() >= loss {
                        flying.push((now + rng.range(0.05, 0.07), 1 - i, w));
                    }
                }
            }
        }
        let [a, b] = up.map(|u| u.current);
        assert!(a.is_some() && a == b, "种子 {seed}：{a:?} {b:?}，丢包 {loss:.2}，相差 {later:.2} 秒");
    }
}
