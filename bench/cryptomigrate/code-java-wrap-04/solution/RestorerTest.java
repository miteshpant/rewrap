import java.util.Arrays;

public class RestorerTest {
    public static void main(String[] args) throws Exception {
        Restorer r = new Restorer();
        byte[] secret = new byte[32];
        Arrays.fill(secret, (byte) 1);
        if (!Arrays.equals(r.openKey(Restorer.sealKey(r.publicKey(), secret)), secret)) {
            throw new AssertionError("round trip");
        }
    }
}
