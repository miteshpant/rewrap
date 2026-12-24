import java.util.Arrays;

public class IssuerTest {
    public static void main(String[] args) throws Exception {
        Issuer r = new Issuer();
        byte[] secret = new byte[32];
        Arrays.fill(secret, (byte) 1);
        if (!Arrays.equals(r.decryptToken(Issuer.encryptToken(r.publicBytes(), secret)), secret)) {
            throw new AssertionError("round trip");
        }
    }
}
