package main

import (
	"crypto/des"
	"crypto/dsa"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
)

func keys(key []byte, a, b []byte) {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	e, _ := ecdsa.GenerateKey(nil, rand.Reader)
	curve := elliptic.P256()
	x, _ := ecdh.X25519().GenerateKey(rand.Reader)
	pub, priv, _ := ed25519.GenerateKey(nil)
	out, _ := curve25519.X25519(a, b)
	tmpl := x509.Certificate{SignatureAlgorithm: x509.SHA256WithRSA}
	old := x509.Certificate{SignatureAlgorithm: x509.SHA1WithRSA}
	h := md5.New()
	c, _ := des.NewTripleDESCipher(key)
	var p dsa.Parameters
	_ = dsa.GenerateParameters(&p, rand.Reader, dsa.L1024N160)
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	cfg.CurvePreferences = []tls.CurveID{tls.CurveP256}
	pq := []tls.CurveID{tls.X25519MLKEM768}
	algo := ssh.KeyAlgoRSA
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, nil)
	dk, _ := mlkem.GenerateKey768()
	_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _ = k, e, curve, x, pub, priv, out, tmpl, old, h, c, cfg, pq, algo, tok, dk
}
