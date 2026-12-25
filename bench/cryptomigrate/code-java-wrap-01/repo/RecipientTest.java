import java.util.Arrays;

public class RecipientTest {
    public static void main(String[] args) throws Exception {
        Recipient r = new Recipient();
        byte[] secret = new byte[32];
        Arrays.fill(secret, (byte) 1);
        if (!Arrays.equals(r.unwrap(Recipient.wrap(r.publicKey(), secret)), secret)) {
            throw new AssertionError("round trip");
        }
    }
}
