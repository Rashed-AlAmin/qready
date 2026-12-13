using System.Security.Cryptography;

public class NearMiss
{
    // RSA.Create(2048) is gone
    public void Ok()
    {
        var sha = SHA256.Create();
        var aes = Aes.Create();
        var x = MyRSA.Create();
        var parsable = "persist universal";
    }
}
