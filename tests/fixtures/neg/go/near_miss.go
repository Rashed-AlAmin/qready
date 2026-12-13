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
	_, _ = universal, msg
	return gcm.Seal(nil, nonce, append(data, sum[:]...), nil)
}
