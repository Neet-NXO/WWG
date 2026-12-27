//! 每包和每次握手的开销：cargo run --release -p wwg-crypto --example speed
use std::hint::black_box;
use std::sync::Arc;
use std::time::Instant;
use wwg_crypto::*;

struct Book(Peer);
impl Directory for Book {
    fn peer(&self, _: &NodeId, _: &Key) -> Option<Peer> {
        Some(self.0.clone())
    }
    fn index_free(&self, _: u32) -> bool {
        true
    }
}

/// 取五轮里最快的一轮，减少别的程序的干扰。
fn time(name: &str, n: u64, mut f: impl FnMut(u64)) {
    let mut best = f64::INFINITY;
    for round in 0..5 {
        let t = Instant::now();
        (0..n).for_each(|i| f(round * n + i));
        best = best.min(t.elapsed().as_secs_f64() / n as f64);
    }
    println!("{name:<38}{:>9.1} ns", best * 1e9);
}

/// 只有一个来源。
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Here;
impl Source for Here {
    fn place(&self) -> u64 {
        0
    }
}

/// 在内存里完成一次握手。
fn connect(cipher: Cipher, ids: &[Arc<Identity>; 2], nok: &Key) -> [Session; 2] {
    let mut hs = ids.clone().map(|id| Handshaker::<Here>::new(id, NetworkId([1; 16]), cipher));
    hs.iter_mut().for_each(|h| h.set_noks(std::slice::from_ref(nok)));
    let books = [1, 0].map(|i| Book(Peer { kem: Some(Box::new(*ids[i].kem_public())), ..Peer::default() }));
    hs[0].start(0.0, 1, Target::new(ids[1].id(), cipher), &books[0]);
    let mut done = [None, None];
    for i in [0, 1] {
        while let Some(o) = hs[i].output() {
            let (to, mut data) = (&mut hs[1 - i], o.piece.seal());
            if let Some(h) = to.header(&data, |_| false) {
                to.on_datagram(0.0, 1, Here, h, &mut data, &books[1 - i]);
            }
        }
        while let Some(e) = hs[1 - i].event() {
            if let Event::Established(e) = e {
                done[1 - i] = Some(e.session);
            }
        }
    }
    done.map(|s| s.expect("握手应当成功"))
}

fn main() {
    println!("本机适合 {:?}；Session 结构 {} 字节", Cipher::best(), size_of::<Session>());
    let ids = [0, 1].map(|_| Arc::new(Identity::generate()));
    let nok = Key::random();
    for cipher in [Cipher::Aes, Cipher::ChaCha] {
        println!("{cipher:?}");
        let [mut a, mut b] = connect(cipher, &ids, &nok);
        let body = [0x45; 1420];
        let mut wire = vec![[0u8; 1444]; 64];
        let mut best = [f64::INFINITY; 2];
        for round in 0..5000 {
            let t = Instant::now();
            wire.iter_mut().enumerate().for_each(|(i, d)| a.seal(1, round * 64 + i as u64, &body, d));
            let sealed = Instant::now();
            for (i, d) in wire.iter_mut().enumerate() {
                assert_eq!(b.open(1, round * 64 + i as u64, d), Some(1420));
            }
            let opened = Instant::now();
            best[0] = best[0].min((sealed - t).as_secs_f64() / 64.0);
            best[1] = best[1].min((opened - sealed).as_secs_f64() / 64.0);
        }
        println!("{:<38}{:>9.1} ns", "  seal 1420 字节（含掩码）", best[0] * 1e9);
        println!("{:<38}{:>9.1} ns", "  open 1420 字节", best[1] * 1e9);
        let mask = Mask::new(cipher, &nok.0);
        let mut tag = [7; 16];
        time("  mask（前后相依）", 2_000_000, |_| {
            tag[0] = mask.mask(&tag) as u8;
        });
        let mut hs = Handshaker::<Here>::new(ids[0].clone(), NetworkId([1; 16]), cipher);
        hs.set_noks(&[nok.clone(), Key::random()]);
        wire.iter_mut().enumerate().for_each(|(i, d)| b.seal(1, i as u64, &body, d));
        time("  header 第一把 NOK 就对", 2_000_000, |i| {
            assert!(hs.header(&wire[i as usize & 63], |h| matches!(h, Header::Session { index, class: 1, .. } if *index == b.remote)).is_some());
        });
        time("  握手，两端合计", 200, |_| {
            black_box(connect(cipher, &ids, &nok));
        });
    }
    let mut replay = Replay::new();
    time("重放窗口 fresh + mark", 5_000_000, |i| {
        if replay.fresh(0, i ^ 3) {
            replay.mark(0, i ^ 3);
        }
    });
    let key = Key::random();
    time("kdf 32 字节", 20_000, |_| {
        black_box(kdf(&key.0, "next", &[]));
    });
    let sig = ids[0].sign(b"x");
    time("ML-DSA-65 签名", 200, |_| {
        black_box(ids[0].sign(b"x"));
    });
    time("ML-DSA-65 验证", 200, |_| assert!(sign::verify(ids[0].dsa_public(), b"x", &sig)));
}
