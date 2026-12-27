//! ML-DSA-65（FIPS 204）。私钥以 32 字节种子保存，上下文串为空。
use aws_lc_rs::signature::{KeyPair, ML_DSA_65, ML_DSA_65_SIGNING, PqdsaKeyPair, UnparsedPublicKey};
use std::fmt;

pub const PUBLIC: usize = 1952;
pub const SIGNATURE: usize = 3309;
pub const SEED: usize = 32;

pub struct Signer(PqdsaKeyPair);
impl Signer {
    pub fn from_seed(seed: &[u8; SEED]) -> Signer {
        Signer(PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, seed).expect("种子长度正确"))
    }
    pub fn public(&self) -> &[u8; PUBLIC] {
        self.0.public_key().as_ref().try_into().expect("公钥长度固定")
    }
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        let mut out = vec![0; SIGNATURE];
        self.0.sign(msg, &mut out).expect("签名缓冲足够大");
        out
    }
}
impl fmt::Debug for Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Signer(..)")
    }
}

/// 公钥或签名的长度、内容不合法时都返回 false。
pub fn verify(public: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    public.len() == PUBLIC && sig.len() == SIGNATURE && UnparsedPublicKey::new(&ML_DSA_65, public).verify(msg, sig).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use libcrux_ml_dsa::ml_dsa_65::{self, MLDSA65Signature, MLDSA65VerificationKey};

    #[test]
    fn matches_libcrux() {
        let signer = Signer::from_seed(&[5; SEED]);
        let theirs = ml_dsa_65::generate_key_pair([5; SEED]);
        assert_eq!(&signer.public()[..], theirs.verification_key.as_ref());

        let sig = signer.sign(b"msg");
        let key = MLDSA65VerificationKey::new(*signer.public());
        assert!(ml_dsa_65::verify(&key, b"msg", b"", &MLDSA65Signature::new(sig.clone().try_into().unwrap())).is_ok());
        let other = ml_dsa_65::sign(&theirs.signing_key, b"msg", b"", [6; 32]).ok().unwrap();
        assert!(verify(signer.public(), b"msg", other.as_ref()));
    }
    #[test]
    fn rejects_changes() {
        let signer = Signer::from_seed(&[5; SEED]);
        let sig = signer.sign(b"msg");
        assert!(verify(signer.public(), b"msg", &sig));
        assert!(!verify(signer.public(), b"msh", &sig));
        assert!(!verify(Signer::from_seed(&[6; SEED]).public(), b"msg", &sig));
        let mut bad = sig.clone();
        bad[1000] ^= 1;
        assert!(!verify(signer.public(), b"msg", &bad));
        assert!(!verify(&signer.public()[1..], b"msg", &sig) && !verify(&[], b"msg", &sig));
        assert!(!verify(signer.public(), b"msg", &sig[1..]) && !verify(signer.public(), b"msg", &[]));
        assert!(!verify(&[0xff; PUBLIC], b"msg", &[0xff; SIGNATURE]));
    }
}
