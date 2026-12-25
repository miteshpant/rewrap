import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import javax.crypto.Cipher;

/** Seals secrets to a recipient's public key. */
public class Issuer {
    private final KeyPair kp;

    public Issuer() throws GeneralSecurityException {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(2048);
        kp = g.generateKeyPair();
    }

    public byte[] publicBytes() {
        return kp.getPublic().getEncoded();
    }

    public byte[] decryptToken(byte[] blob) throws GeneralSecurityException {
        Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        c.init(Cipher.DECRYPT_MODE, kp.getPrivate());
        return c.doFinal(blob);
    }

    public static byte[] encryptToken(byte[] publicKey, byte[] secret) throws GeneralSecurityException {
        PublicKey k = KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(publicKey));
        Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        c.init(Cipher.ENCRYPT_MODE, k);
        return c.doFinal(secret);
    }
}
