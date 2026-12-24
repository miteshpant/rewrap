import java.util.Arrays;

public class CustodianTest {
    public static void main(String[] args) throws Exception {
        Custodian r = new Custodian();
        byte[] secret = new byte[32];
        Arrays.fill(secret, (byte) 1);
        if (!Arrays.equals(r.unwrapDek(Custodian.wrapDek(r.publicKey(), secret)), secret)) {
            throw new AssertionError("round trip");
        }
    }
}
