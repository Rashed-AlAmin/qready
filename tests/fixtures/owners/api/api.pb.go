package api

func Key() { k, _ := rsa.GenerateKey(rand.Reader, 2048); _ = k }
