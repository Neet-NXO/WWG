//! ML-KEM-768（FIPS 203）。私钥以 64 字节种子（d ‖ z）保存。
use crate::Key;
use libcrux_ml_kem::mlkem768::{self, MlKem768PrivateKey};
use std::fmt;
use zeroize::Zeroizing;

pub const PUBLIC: usize = 1184;
pub const CIPHERTEXT: usize = 1088;
pub const SEED: usize = 64;
pub type Public = [u8; PUBLIC];
pub type Ciphertext = [u8; CIPHERTEXT];

/// 解封装私钥。丢弃时由 libcrux 清零。
pub struct Secret(Box<MlKem768PrivateKey>);
impl Secret {
    pub fn from_seed(seed: &[u8; SEED]) -> (Secret, Box<Public>) {
        let (secret, public) = mlkem768::generate_key_pair(*seed).into_parts();
        (Secret(Box::new(secret)), Box::new(public.into()))
    }
    /// 密文不对时得到的是随机密钥（隐式拒绝），由后面的认证发现。
    pub fn decap(&self, ct: &Ciphertext) -> Key {
        Key(mlkem768::decapsulate(&self.0, &ct.into()))
    }
}
impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(..)")
    }
}

/// 封装。公钥不合法时为 None。random 必须是新的随机数，见 [`crate::Identity::encap`]。
pub fn encap(public: &Public, random: &[u8; 32]) -> Option<(Ciphertext, Key)> {
    let public = public.into();
    if !mlkem768::validate_public_key(&public) {
        return None;
    }
    let (ct, shared) = mlkem768::encapsulate(&public, *random);
    let shared = Zeroizing::new(shared);
    Some((ct.into(), Key(*shared)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::kem::{DecapsulationKey, EncapsulationKey, ML_KEM_768};

    #[test]
    fn matches_aws_lc() {
        let mut seed = [0; SEED];
        wwg_base::random(&mut seed);
        let (secret, public) = Secret::from_seed(&seed);
        let (ct, shared) = EncapsulationKey::new(&ML_KEM_768, &public[..]).unwrap().encapsulate().unwrap();
        assert_eq!(secret.decap(ct.as_ref().try_into().unwrap()).0, shared.as_ref());

        let theirs = DecapsulationKey::generate(&ML_KEM_768).unwrap();
        let public = theirs.encapsulation_key().unwrap().key_bytes().unwrap();
        let (ct, shared) = encap(public.as_ref().try_into().unwrap(), &[3; 32]).unwrap();
        assert_eq!(theirs.decapsulate(ct[..].into()).unwrap().as_ref(), shared.0);
    }
    #[test]
    fn deterministic_and_checked() {
        let (secret, public) = Secret::from_seed(&[1; SEED]);
        assert_eq!(public, Secret::from_seed(&[1; SEED]).1);
        let (ct, shared) = encap(&public, &[2; 32]).unwrap();
        assert!(encap(&public, &[2; 32]).unwrap().0 == ct && encap(&public, &[4; 32]).unwrap().0 != ct);
        assert_eq!(secret.decap(&ct), shared);
        let mut bad = ct;
        bad[500] ^= 1;
        assert_ne!(secret.decap(&bad), shared);
        // 系数不小于 3329 的公钥必须拒绝。
        assert!(encap(&[0xff; PUBLIC], &[2; 32]).is_none());
    }
}
