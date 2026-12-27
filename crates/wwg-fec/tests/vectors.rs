//! 与 Python、C 参考实现对照：同一份测试向量，编码、解码逐字节一致。
use std::collections::BTreeMap;
use wwg_base::{Buf, Rng, expand};
use wwg_fec::*;

struct Book {
    got: BTreeMap<u64, Vec<u8>>,
    hi: u64,
}
impl Store for Book {
    fn symbol(&self, sid: u64) -> Option<&[u8]> {
        self.got.get(&sid).map(|x| &x[..])
    }
    fn missing(&self, sid: u64) -> bool {
        sid < self.hi && !self.got.contains_key(&sid)
    }
}
fn hex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}
fn sym(p: &[u8]) -> Vec<u8> {
    [&(p.len() as u16).to_be_bytes(), p].concat()
}
fn ids(s: &str) -> Vec<u64> {
    if s == "-" { vec![] } else { s.split(',').map(|x| x.parse().unwrap()).collect() }
}

#[test]
fn reference_vectors() {
    let text = include_str!("vectors.txt");
    let g = gf();
    let (mut sent, mut book, mut dec) = (BTreeMap::new(), Book { got: BTreeMap::new(), hi: 0 }, Decoder::default());
    let mut seen = BTreeMap::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split(' ').collect();
        let n = |i: usize| f[i].parse::<u64>().unwrap();
        *seen.entry(f[0]).or_insert(0) += 1;
        match f[0] {
            "rng" => {
                let mut r = Rng(n(1));
                assert!(f[2..].iter().all(|x| r.next() == u64::from_str_radix(x, 16).unwrap()));
            }
            "mul" => assert_eq!(g.mul(n(1) as u8, n(2) as u8) as u64, n(3)),
            "inv" => assert_eq!(g.inv(n(1) as u8) as u64, n(2)),
            "mix" => {
                let p = Plan { seed: n(1), e: n(2), w: n(3), stride: n(4), gap: n(5) };
                let got: Vec<String> = mix(p).map(|(s, c)| format!("{s}:{c}")).collect();
                assert_eq!(got.join(","), f[6]);
            }
            "head" => {
                let p = Plan { seed: 0, e: n(1), w: n(2), stride: n(3), gap: n(4) };
                assert_eq!(p.head()[..], hex(f[5]));
                assert_eq!(Plan::read(0, n(1), &p.head()), p);
            }
            "expand" => assert_eq!(expand(n(1), n(2), 24), n(3)),
            "drop" | "source" => {
                let (sid, s) = (n(1), sym(&hex(f[2])));
                sent.insert(sid, s.clone());
                if f[0] == "source" {
                    book.hi = book.hi.max(sid + 1);
                    book.got.insert(sid, s);
                    dec.learned(g, &book, sid);
                    check(&mut dec, &mut book, &sent, &ids(f[3]));
                }
            }
            "repair" => {
                let body = hex(f[5]);
                let (h, sym) = body.split_first_chunk().unwrap();
                let p = Plan::read(n(1), book.hi, h);
                let mut out = p.head().to_vec();
                encode(g, p, |i| &sent[&i][..], &mut out);
                assert_eq!(out, body);
                book.hi = book.hi.max(p.e + 1);
                let mut d = Buf::new();
                d.extend_from_slice(sym);
                dec.add(g, &book, p, d);
                check(&mut dec, &mut book, &sent, &ids(f[6]));
            }
            "missing" => {
                let left: Vec<u64> = (0..book.hi).filter(|s| book.missing(*s)).collect();
                assert_eq!(left, ids(f[1]));
            }
            _ => {}
        }
    }
    assert!(seen["repair"] >= 16 && seen["source"] > 50);
}

fn check(dec: &mut Decoder, book: &mut Book, sent: &BTreeMap<u64, Vec<u8>>, want: &[u64]) {
    let mut got = vec![];
    for (sid, d) in std::mem::take(&mut dec.solved) {
        assert_eq!(&d[..], &sent[&sid][..]);
        got.push(sid);
        book.got.insert(sid, d.to_vec());
    }
    got.sort_unstable();
    assert_eq!(got, want);
    assert_eq!(dec.bad, 0);
}

/// 控制器与参考实现的输出对照。
#[test]
fn control_matches_reference() {
    let mut c = Control::default();
    let mut n = 0;
    for line in include_str!("vectors.txt").lines() {
        let f: Vec<&str> = line.split(' ').collect();
        let x = |i: usize| f[i].parse::<f64>().unwrap();
        match f[0] {
            "control" => {
                const PKT: f64 = 1472.0;
                c.update(&Input {
                    t: x(1),
                    dt: x(2),
                    sent: x(3),
                    lost: x(4),
                    runs: x(5),
                    p0: x(6),
                    kappa: x(7),
                    paths: x(8) as usize,
                    srtt: x(9),
                    used: x(10) * PKT,
                    capacity: x(11) * PKT,
                    allowed: true,
                    ..Default::default()
                });
                n += 1;
                if f[12] == "off" {
                    assert!(!c.on, "{line}");
                } else {
                    let got = (c.rho, c.w as f64, c.stride as f64, c.gap(c.w as u64, x(10) * PKT) as f64);
                    assert!((got.0 - x(12)).abs() < 2e-6 && got.1 == x(13) && got.2 == x(14) && got.3 == x(15), "{line}\n{got:?}");
                }
            }
            "miss" => c.missed(x(1), x(2)),
            "forget" => c.forget(),
            _ => {}
        }
    }
    assert_eq!(n, 41);
}
