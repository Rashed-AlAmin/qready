const crypto = require('crypto');
const forge = require('node-forge');
const { ml_kem768 } = require('@noble/post-quantum/ml-kem');

function keys(password, key, iv) {
  const { publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const h = crypto.createHash('md5').update(password).digest('hex');
  const ecdh = crypto.createECDH('prime256v1');
  const alg = { name: 'ECDSA', namedCurve: 'P-256' };
  const c = crypto.createCipheriv('des-ede3-cbc', key, iv);
  const kp = forge.pki.rsa.generateKeyPair(2048);
  const jwtOpts = { algorithm: 'RS256' };
  return [publicKey, h, ecdh, alg, c, kp, jwtOpts, ml_kem768];
}
const u = 'http://example.com/x'; const h2 = crypto.createHash('sha1');
const signer = crypto.createSign('RSA-SHA256');
const sealed = crypto.publicEncrypt(publicKey, Buffer.from('x'));
