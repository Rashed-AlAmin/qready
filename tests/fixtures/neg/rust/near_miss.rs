// use rsa::RsaPrivateKey;
/* p256::ecdsa::SigningKey */
use sha2::Sha256;

fn pick<'a>(x: &'a str, y: &'a str) -> &'a str {
    let c = 'x';
    if x.len() > y.len() { x } else { y }
}
