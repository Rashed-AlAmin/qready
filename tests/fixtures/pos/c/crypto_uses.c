#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <sodium.h>

void keys(unsigned char *buf, size_t len, unsigned char *out, unsigned char *pk, unsigned char *sk, SSL_CTX *ctx)
{
    RSA *r = RSA_new();
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    EC_KEY *k = EC_KEY_new_by_curve_name(0);
    int nid = NID_secp384r1;
    DH *dh = DH_new();
    unsigned char *d = MD5(buf, len, out);
    const EVP_CIPHER *c = EVP_des_ede3_cbc();
    crypto_sign_keypair(pk, sk);
    SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519");
}
