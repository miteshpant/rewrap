import java.util.Arrays;

public class OwnerTest {
    public static void main(String[] args) throws Exception {
        Owner r = new Owner();
        byte[] secret = new byte[32];
        Arrays.fill(secret, (byte) 1);
        if (!Arrays.equals(r.open(Owner.seal(r.exportPublic(), secret)), secret)) {
            throw new AssertionError("round trip");
        }
    }
}
