//! 合规检查里的证书：检查管理员填的 CA，核对设备出示的证书和签名。
use crate::util::{Time, hex};
use rustls::crypto::{WebPkiSupportedAlgorithms, aws_lc_rs};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, TrustAnchor, UnixTime};
use std::collections::BTreeMap;
use std::time::Duration;
use webpki::{EndEntityCert, KeyUsage, anchor_from_trusted_cert};
use wwg_control::proof::{PROOFS, Proof, Proofs, statement};
use wwg_crypto::{Key, NodeId};

/// 随机数每隔这么久换一次，设备随之重新签名。
const WINDOW: i64 = 12 * 3600 * 1000;
/// 换了以后，凭上一个随机数取得的资格再留这么久，设备正好可以重新证明。
const GRACE: i64 = 3600 * 1000;
/// 一条链最多几张证书。
const LINKS: usize = 8;

/// 管理员填的一项 CA，可以有几张证书。用证书内容的散列来称呼，重新排版不影响已经证明过的。
pub fn name(ca: &str) -> String {
    let all: Vec<_> = CertificateDer::pem_slice_iter(ca.as_bytes()).flatten().collect();
    let parts: Vec<&[u8]> = [b"wwg ca".as_slice()].into_iter().chain(all.iter().map(|c| c.as_ref())).collect();
    hex(&wwg_crypto::hash(&parts))
}
pub fn check(ca: &str) -> Result<(), &'static str> {
    // 整段内容会发给要出示证书的设备。
    if ca.contains("PRIVATE KEY") {
        return Err("里面有私钥。这里只填 CA 证书，私钥不要交给任何人");
    }
    let all: Result<Vec<_>, _> = CertificateDer::pem_slice_iter(ca.as_bytes()).collect();
    match all {
        Ok(a) if !a.is_empty() && a.iter().all(|c| anchor_from_trusted_cert(c).is_ok()) => Ok(()),
        _ => Err("不是 PEM 格式的证书，应以 -----BEGIN CERTIFICATE----- 开头"),
    }
}

/// 签发随机数，并核对用它签的名。
pub struct Certs {
    secret: Key,
}
impl Default for Certs {
    fn default() -> Self {
        Certs { secret: Key::random() }
    }
}
impl Certs {
    pub fn window(now: Time) -> i64 {
        now.0.div_euclid(WINDOW)
    }
    /// 下一次换随机数的时刻。
    pub fn next(now: Time) -> Time {
        Time((Self::window(now) + 1) * WINDOW)
    }
    pub fn nonce(&self, window: i64) -> [u8; 32] {
        wwg_crypto::hash(&[b"wwg cert nonce", &self.secret.0, &window.to_be_bytes()])
    }
    /// 设备证明了自己持有哪些 CA 签发的证书，各到什么时候为止。用的不是现在的随机数时为空。
    pub fn verify(&self, id: &NodeId, p: &Proofs, cas: &[String], now: Time) -> Option<BTreeMap<String, Time>> {
        let w = Self::window(now);
        let w = [w, w - 1].into_iter().find(|w| self.nonce(*w) == p.nonce)?;
        let until = Time((w + 1) * WINDOW + GRACE);
        if until <= now {
            return None;
        }
        let algs = aws_lc_rs::default_provider().signature_verification_algorithms;
        let said = statement(id, &p.nonce);
        let mut out = BTreeMap::new();
        for x in p.all.iter().take(PROOFS).filter(|x| x.chain.len() <= LINKS) {
            let chain: Vec<CertificateDer> = x.chain.iter().map(|c| c.0.as_slice().into()).collect();
            let Some((leaf, rest)) = chain.split_first() else { continue };
            let Ok(leaf) = EndEntityCert::try_from(leaf) else { continue };
            if !signed(&algs, &leaf, x, &said) {
                continue;
            }
            for ca in cas {
                let roots: Vec<_> = CertificateDer::pem_slice_iter(ca.as_bytes()).flatten().collect();
                let roots: Vec<TrustAnchor> = roots.iter().filter_map(|c| anchor_from_trusted_cert(c).ok()).collect();
                let good = |t: Time| {
                    let at = UnixTime::since_unix_epoch(Duration::from_millis(t.0.max(0) as u64));
                    leaf.verify_for_usage(algs.all, &roots, rest, at, KeyUsage::client_auth(), None, None).is_ok()
                };
                if let Some(t) = last(now, until, good) {
                    let best = out.entry(name(ca)).or_insert(t);
                    *best = (*best).max(t);
                }
            }
        }
        Some(out)
    }
}
fn signed(algs: &WebPkiSupportedAlgorithms, leaf: &EndEntityCert, x: &Proof, said: &[u8]) -> bool {
    let fits = algs.mapping.iter().filter(|a| u16::from(a.0) == x.scheme).flat_map(|a| a.1);
    fits.into_iter().any(|a| leaf.verify_signature(*a, said, &x.sig.0).is_ok())
}
/// 从 now 起一直合格到什么时候，不超过 end；现在就不合格时为空。证书在中途到期的，精确到秒。
fn last(now: Time, end: Time, good: impl Fn(Time) -> bool) -> Option<Time> {
    if !good(now) {
        return None;
    }
    if good(end) {
        return Some(end);
    }
    let (mut a, mut b) = (now.0, end.0);
    while b - a > 1000 {
        let m = a + (b - a) / 2;
        *(if good(Time(m)) { &mut a } else { &mut b }) = m;
    }
    Some(Time(a))
}

/// 测试用的 CA 和设备证书。
#[cfg(test)]
pub mod fake {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, PKCS_ECDSA_P256_SHA256, SigningKey, date_time_ymd};
    use wwg_control::proof::Der;

    pub struct Ca {
        pub pem: String,
        der: Vec<u8>,
        issuer: Issuer<'static, KeyPair>,
    }
    fn params(name: &str) -> CertificateParams {
        let mut p = CertificateParams::default();
        p.distinguished_name.push(DnType::CommonName, name);
        p
    }
    fn key() -> KeyPair {
        KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap()
    }
    impl Ca {
        pub fn new(name: &str, by: Option<&Ca>) -> Ca {
            let (mut p, key) = (params(name), key());
            p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            let c = by.map_or_else(|| p.self_signed(&key), |b| p.signed_by(&key, &b.issuer)).unwrap();
            let pem = format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", crate::oidc::base64(c.der()));
            Ca { pem, der: c.der().to_vec(), issuer: Issuer::new(p, key) }
        }
        /// 签发一张证书，马上用它来证明。`mid` 是一起出示的中间证书。
        pub fn prove(&self, id: &NodeId, nonce: &[u8; 32], mid: &[&Ca], edit: impl FnOnce(&mut CertificateParams)) -> Proof {
            let (mut p, key) = (params("设备"), key());
            (p.not_before, p.not_after) = (date_time_ymd(2020, 1, 1), date_time_ymd(2090, 1, 1));
            edit(&mut p);
            let c = p.signed_by(&key, &self.issuer).unwrap();
            let chain = [Der(c.der().to_vec())].into_iter().chain(mid.iter().map(|m| Der(m.der.clone())));
            Proof { chain: chain.collect(), scheme: 0x0403, sig: Der(key.sign(&statement(id, nonce)).unwrap()) }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fake::Ca;
    use super::*;
    use rcgen::{ExtendedKeyUsagePurpose, date_time_ymd};

    #[test]
    fn who_holds_what() {
        let (id, now) = (NodeId([5; 32]), Time::parse("2027-01-15T08:00:00Z").unwrap());
        let (c, w) = (Certs::default(), Certs::window(now));
        let nonce = c.nonce(w);
        let (root, other) = (Ca::new("root", None), Ca::new("other", None));
        let mid = Ca::new("mid", Some(&root));
        let cas = [root.pem.clone(), other.pem.clone()];
        let end = Certs::next(now).plus_secs(3600);
        let held = |all: Vec<Proof>| c.verify(&id, &Proofs { nonce, all }, &cas, now).unwrap();
        let only = |ca: &Ca, t: Time| BTreeMap::from([(name(&ca.pem), t)]);
        let (a, b) = (mid.prove(&id, &nonce, &[&mid], |_| {}), other.prove(&id, &nonce, &[], |_| {}));
        assert_eq!(held(vec![a.clone()]), only(&root, end));
        assert_eq!(held(vec![a.clone(), b.clone()]).len(), 2);
        assert!(held(vec![]).is_empty());
        // 缺中间证书、别的设备的签名、改过的签名、用途不对的、算法不符的
        let mut bad = vec![mid.prove(&id, &nonce, &[], |_| {}), root.prove(&NodeId([6; 32]), &nonce, &[], |_| {})];
        bad.push(root.prove(&id, &c.nonce(w - 1), &[], |_| {}));
        bad.push(root.prove(&id, &nonce, &[], |p| p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth]));
        bad.push(Proof { scheme: 0x0503, ..b.clone() });
        bad.push(Proof { chain: vec![], ..b.clone() });
        bad.push(Proof { sig: a.sig.clone(), ..b.clone() });
        for x in bad {
            assert!(held(vec![x]).is_empty());
        }
        assert!(!held(vec![root.prove(&id, &nonce, &[], |p| p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth])]).is_empty());
        // 已经过期、还没有生效的不算；半路到期的只到那时为止
        assert!(held(vec![root.prove(&id, &nonce, &[], |p| p.not_after = date_time_ymd(2027, 1, 15))]).is_empty());
        assert!(held(vec![root.prove(&id, &nonce, &[], |p| p.not_before = date_time_ymd(2027, 1, 16))]).is_empty());
        let late = Time::parse("2027-01-15T23:30:00Z").unwrap();
        let p = Proofs { nonce: c.nonce(Certs::window(late)), all: vec![] };
        let soon = root.prove(&id, &p.nonce, &[], |p| p.not_after = date_time_ymd(2027, 1, 16));
        let t = c.verify(&id, &Proofs { all: vec![soon], ..p }, &cas, late).unwrap()[&name(&root.pem)];
        assert!((t.0 - Time::parse("2027-01-16T00:00:00Z").unwrap().0).abs() <= 1000, "{t:?}");
        // 换了随机数以后，上一个还能用一小时，再往前的和别的控制台的都不行
        let p = Proofs { nonce, all: vec![b] };
        assert_eq!(c.verify(&id, &p, &cas, Certs::next(now).plus_secs(3599)), Some(only(&other, end)));
        assert_eq!((c.verify(&id, &p, &cas, end), Certs::default().verify(&id, &p, &cas, now)), (None, None));
    }

    #[test]
    fn what_an_administrator_may_paste() {
        let (a, b) = (Ca::new("a", None).pem, Ca::new("b", None).pem);
        assert!(check(&a).is_ok() && check(&format!("说明\n{a}{b}")).is_ok());
        assert!(name(&a) == name(&format!("说明\r\n{}", a.replace('\n', "\r\n"))) && name(&a) != name(&b));
        let cut = a.replacen("MII", "MIJ", 1);
        for bad in ["", "x", &cut, &a[..a.len() / 2], &format!("{a}-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----\n")] {
            assert!(check(bad).is_err(), "{bad}");
        }
    }
}
