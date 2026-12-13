#include <openssl/evp.h>
/* RSA_new() and EVP_PKEY_RSA are not used any more */
// MD5(buf, len, out);
int universal_count;
unsigned char md[SHA1_DIGEST_LENGTH];
void ok(void)
{
    const EVP_CIPHER *c = EVP_aes_256_gcm();
    const EVP_MD *m = EVP_sha256();
}
