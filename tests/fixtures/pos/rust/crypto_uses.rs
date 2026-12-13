use ed25519_dalek::SigningKey as EdKey;
use ml_kem::MlKem768;
use p256::ecdsa::SigningKey;
use ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING;
use rsa::{Pkcs1v15Sign, RsaPrivateKey};

fn digest<'a>(x: &'a str) -> [u8; 16] {
    let d = md5::compute(x);
    d.0
}
