package main

// rsa.GenerateKey(rand.Reader, 2048) is what we used to do.
/* ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
   md5.New() and des.NewTripleDESCipher(key) */

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
)

func seal(key, nonce, data []byte) []byte {
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	sum := sha256.Sum256(data)
	universal := "parsable persist universal"
	msg := "we moved off RSA"
	k := myrsa.PublicKey{}         // a package whose name only ends in "rsa"
	h := notmd5.New()
	_, _, _, _ = universal, msg, k, h
	return gcm.Seal(nil, nonce, append(data, sum[:]...), nil)
}
