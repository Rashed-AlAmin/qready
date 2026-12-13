import java.security.*;
import javax.crypto.*;

public class CryptoUses {
    public void keys() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        KeyPairGenerator ec = KeyPairGenerator.getInstance("EC");
        KeyAgreement dh = KeyAgreement.getInstance("DH");
        KeyPairGenerator ed = KeyPairGenerator.getInstance("Ed25519");
        Signature s1 = Signature.getInstance("SHA256withRSA");
        Signature s2 = Signature.getInstance("SHA256withECDSA");
        Signature s3 = Signature.getInstance("SHA1withRSA");
        MessageDigest md = MessageDigest.getInstance("MD5");
        Cipher c = Cipher.getInstance("DESede/CBC/PKCS5Padding");
        RSAKeyPairGenerator g = new RSAKeyPairGenerator();
        KeyPairGenerator pq = KeyPairGenerator.getInstance("ML-KEM");
    }
}
