using System.Security.Cryptography;

public class CryptoUses
{
    public void Keys(SecurityKey key)
    {
        using var rsa = RSA.Create(2048);
        using var ec = ECDsa.Create();
        var md5 = MD5.Create();
        var creds = new SigningCredentials(key, SecurityAlgorithms.RsaSha256);
        var kem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
    }
}
