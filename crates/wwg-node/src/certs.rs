//! 替本机出示证书：在证书目录里找到控制台认可的 CA 签发的、而且有私钥的，用私钥签名。
//! 目录里放 PEM 文件，证书、中间证书、私钥可以分开，也可以在一个文件里，文件名随意。私钥不离开本机。
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, UnixTime};
use rustls::server::WebPkiClientVerifier;
use rustls::sign::CertifiedKey;
use rustls::{RootCertStore, SignatureScheme};
use std::path::Path;
use std::sync::Arc;
use std::time::SystemTime;
use wwg_control::proof::{Der, PROOFS, Proof, Proofs, Prove, ROOM, statement};
use wwg_crypto::NodeId;

/// 最多看这么多个文件，每个最多这么大。
const FILES: usize = 64;
const BIG: u64 = 64 << 10;
/// 一条证书链里，除了设备自己的，最多再带这么多张。
const LINKS: usize = 5;

/// 目录里有哪些文件：名称、修改时间、大小。没有变就不必重新读。
type Listing = Vec<(std::ffi::OsString, Option<SystemTime>, u64)>;

/// 上次按什么要求、什么文件出示的。
#[derive(Default)]
pub struct Certs {
    seen: Option<(Prove, Listing)>,
    pub proofs: Proofs,
    /// 已经告诉控制台了。
    pub told: bool,
}
impl Certs {
    /// 要求或文件变了时重新来过。返回要不要告诉控制台。
    pub fn look(&mut self, id: &NodeId, want: &Prove, dir: &Path) -> bool {
        let now = listing(dir);
        if self.seen.as_ref().is_none_or(|s| s.0 != *want || s.1 != now) {
            let all = collect(id, want, dir, &now);
            self.proofs = Proofs { nonce: want.nonce, all };
            (self.seen, self.told) = (Some((want.clone(), now)), false);
        }
        !self.told
    }
}
fn listing(dir: &Path) -> Listing {
    let mut all: Listing = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        // 往往是指向别处的符号链接，所以看它指向的文件。
        .filter_map(|f| Some((f.file_name(), std::fs::metadata(f.path()).ok().filter(|m| m.is_file() && m.len() <= BIG)?)))
        .map(|(name, m)| (name, m.modified().ok(), m.len()))
        .collect();
    all.sort();
    all.truncate(FILES);
    all
}

fn collect(id: &NodeId, want: &Prove, dir: &Path, files: &Listing) -> Vec<Proof> {
    let provider = Arc::new(aws_lc_rs::default_provider());
    let (mut certs, mut keys) = (vec![], vec![]);
    for (name, ..) in files {
        let Ok(b) = std::fs::read(dir.join(name)) else { continue };
        certs.extend(CertificateDer::pem_slice_iter(&b).flatten());
        keys.extend(PrivateKeyDer::pem_slice_iter(&b).flatten().filter_map(|k| provider.key_provider.load_private_key(k).ok()));
    }
    // 有私钥的才是本机的，其余的可能是中间证书。
    let own: Vec<CertifiedKey> =
        certs.iter().flat_map(|c| keys.iter().map(|k| CertifiedKey::new(vec![c.clone()], k.clone()))).filter(|x| x.keys_match().is_ok()).collect();
    let (now, mut out, mut room) = (UnixTime::now(), Vec::<Proof>::new(), ROOM);
    for ca in &want.cas {
        let Some(roots) = roots(ca) else { continue };
        let hit = own.iter().find_map(|x| Some((x, chain(&provider, &roots, &x.cert[0], &certs, now)?)));
        let Some((x, chain)) = hit else { continue };
        // 几个 CA 可能认同一张。
        if out.iter().any(|p| p.chain == chain) {
            continue;
        }
        let size: usize = chain.iter().map(|c| c.0.len()).sum();
        if out.len() == PROOFS || size + 600 > room {
            break;
        }
        const SCHEMES: [SignatureScheme; 6] = [
            SignatureScheme::ED25519,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA512,
        ];
        let Some(signer) = x.key.choose_scheme(&SCHEMES) else { continue };
        if let Ok(sig) = signer.sign(&statement(id, &want.nonce)) {
            room -= size + 600;
            out.push(Proof { chain, scheme: signer.scheme().into(), sig: Der(sig) });
        }
    }
    out
}
fn roots(pem: &str) -> Option<Arc<RootCertStore>> {
    let mut r = RootCertStore::empty();
    r.add_parsable_certificates(CertificateDer::pem_slice_iter(pem.as_bytes()).flatten());
    (!r.is_empty()).then(|| r.into())
}
/// 从 leaf 到其中一个根的链，不含根。
fn chain(
    provider: &Arc<CryptoProvider>,
    roots: &Arc<RootCertStore>,
    leaf: &CertificateDer<'static>,
    all: &[CertificateDer<'static>],
    now: UnixTime,
) -> Option<Vec<Der>> {
    let v = WebPkiClientVerifier::builder_with_provider(roots.clone(), provider.clone()).build().ok()?;
    let mut rest: Vec<CertificateDer> = all.iter().filter(|c| *c != leaf).cloned().collect();
    rest.dedup();
    v.verify_client_cert(leaf, &rest, now).ok()?;
    // 去掉用不着的，剩下的就是链上的。
    let mut i = 0;
    while i < rest.len() {
        let c = rest.remove(i);
        if v.verify_client_cert(leaf, &rest, now).is_err() {
            rest.insert(i, c);
            i += 1;
        }
    }
    (rest.len() <= LINKS).then(|| [leaf].into_iter().chain(&rest).map(|c| Der(c.to_vec())).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
    use wwg_carrier::pem;

    struct Ca {
        issuer: Issuer<'static, KeyPair>,
        pem: String,
    }
    fn params(name: &str) -> CertificateParams {
        let mut p = CertificateParams::default();
        p.distinguished_name.push(rcgen::DnType::CommonName, name);
        p
    }
    fn ca(name: &str, by: Option<&Ca>) -> Ca {
        let (mut p, key) = (params(name), KeyPair::generate().unwrap());
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let c = by.map_or_else(|| p.self_signed(&key), |b| p.signed_by(&key, &b.issuer)).unwrap();
        Ca { pem: pem("CERTIFICATE", c.der()), issuer: Issuer::new(p, key) }
    }
    fn leaf(name: &str, by: &Ca) -> (String, String) {
        let key = KeyPair::generate().unwrap();
        (pem("CERTIFICATE", params(name).signed_by(&key, &by.issuer).unwrap().der()), pem("PRIVATE KEY", &key.serialize_der()))
    }

    #[test]
    fn finds_the_right_certificate() {
        let dir = std::env::temp_dir().join(format!("wwg-certs-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let write = |n: &str, s: &str| std::fs::write(dir.join(n), s).unwrap();
        let (root, other) = (ca("root", None), ca("other", None));
        let (mid, far) = (ca("mid", Some(&root)), ca("far", Some(&other)));
        let ((a, a_key), (b, b_key), (c, _)) = (leaf("a", &mid), leaf("b", &other), leaf("c", &root));
        let id = NodeId([5; 32]);
        let mut x = Certs::default();
        let want = |cas: &[&Ca]| Prove { nonce: [1; 32], cas: cas.iter().map(|c| c.pem.clone()).collect() };
        // 目录不存在、没有合适的，也要告诉控制台
        assert!(x.look(&id, &want(&[&root]), &dir.join("none")) && x.proofs.all.is_empty());
        write("c.pem", &c); // 没有私钥
        write("a.crt", &a);
        write("a.key", &a_key);
        assert!(x.look(&id, &want(&[&root]), &dir) && x.proofs.all.is_empty(), "缺中间证书");
        write("chain.pem", &(far.pem.clone() + &mid.pem));
        write("b.pem", &(b + &b_key));
        assert!(x.look(&id, &want(&[&root]), &dir));
        x.told = true;
        let ders: Vec<usize> = x.proofs.all.iter().map(|p| p.chain.len()).collect();
        assert_eq!((ders, x.proofs.all[0].scheme), (vec![2], 0x0503));
        assert!(!x.look(&id, &want(&[&root]), &dir), "没有变化");
        // 随机数变了要重新签；几个 CA 各出示一张，同一张只出示一次。
        let old = x.proofs.all[0].sig.clone();
        let again = Prove { nonce: [2; 32], ..want(&[&root, &other, &mid]) };
        assert!(x.look(&id, &again, &dir) && x.proofs.nonce == [2; 32]);
        let ders: Vec<usize> = x.proofs.all.iter().map(|p| p.chain.len()).collect();
        assert!(ders == [2, 1, 1] && x.proofs.all[0].sig != old, "{ders:?}");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
