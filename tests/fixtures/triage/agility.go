package triage

func fromConfig(cfg Config) {
	k, _ := rsa.GenerateKey(rand.Reader, cfg.KeyBits)
	_ = k
}




func persisted() []byte {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	return x509.MarshalPKCS1PrivateKey(k)
}




func delegated() *tls.Config {
	return &tls.Config{}
}




func manyCalls(msg []byte) {
	a, _ := rsa.GenerateKey(rand.Reader, 2048)
	b, _ := rsa.GenerateKey(rand.Reader, 2048)
	c, _ := rsa.GenerateKey(rand.Reader, 2048)
	_, _, _ = a, b, c
}
