import java.security.*;

public class NearMiss {
    // KeyPairGenerator.getInstance("RSA") was removed
    /* Signature.getInstance("SHA1withRSA") */
    public void ok() throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        String universal = "parsable persist";
    }
}
