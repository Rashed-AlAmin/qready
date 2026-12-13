package main

func main() {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	_ = k
}
