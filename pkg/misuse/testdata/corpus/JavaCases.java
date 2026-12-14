// Labelled Java misuse cases: each expected finding carries a want comment
// on its line; everything else must stay quiet.
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.Random;
import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLSession;
import javax.net.ssl.X509TrustManager;

class JavaCases {
    static final String KEY = "0123456789abcdef";
    static final int BITS = 1024;
    static final String MODE = "AES/ECB/PKCS5Padding";

    // Positive: bare "AES" defaults to ECB
    Cipher ecb1() throws Exception {
        return Cipher.getInstance("AES"); // want "java-ecb-mode"
    }

    // Positive: ECB through a constant
    Cipher ecb2() throws Exception {
        return Cipher.getInstance(MODE); // want "java-ecb-mode"
    }

    // Negative: GCM
    Cipher gcm() throws Exception {
        return Cipher.getInstance("AES/GCM/NoPadding");
    }

    // Negative: RSA "ECB" names no block mode
    Cipher rsa() throws Exception {
        return Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
    }

    // Positive: zero IV
    IvParameterSpec iv1() {
        return new IvParameterSpec(new byte[16]); // want "java-static-iv"
    }

    // Positive: IV from a string
    IvParameterSpec iv2() {
        return new IvParameterSpec("abcdefghijklmnop".getBytes()); // want "java-static-iv"
    }

    // Negative: random IV
    IvParameterSpec iv3() {
        byte[] iv = new byte[16];
        new SecureRandom().nextBytes(iv);
        return new IvParameterSpec(iv);
    }

    // Positive: fixed GCM nonce
    GCMParameterSpec nonce() {
        return new GCMParameterSpec(128, new byte[12]); // want "java-static-iv"
    }

    // Positive: hardcoded key through a constant
    SecretKeySpec key1() {
        return new SecretKeySpec(KEY.getBytes(), "AES"); // want "java-hardcoded-key"
    }

    // Positive: hardcoded key literal
    SecretKeySpec key2() {
        return new SecretKeySpec(new byte[] {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}, "AES"); // want "java-hardcoded-key"
    }

    // Negative: key bytes from a parameter
    SecretKeySpec key3(byte[] k) {
        return new SecretKeySpec(k, "AES");
    }

    // Positive: RSA-1024 through a constant
    KeyPairGenerator weak() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(BITS); // want "java-weak-rsa"
        return g;
    }

    // Negative: RSA-3072
    KeyPairGenerator strong() throws Exception {
        KeyPairGenerator h = KeyPairGenerator.getInstance("RSA");
        h.initialize(3072);
        return h;
    }

    // Positive: java.util.Random for key bytes
    byte[] randomKey() {
        Random r = new Random();
        byte[] k = new byte[32];
        r.nextBytes(k); // want "java-insecure-random"
        return k;
    }

    // Positive: Math.random for a token
    String token() {
        String resetToken = Long.toHexString(Double.doubleToLongBits(Math.random())); // want "java-insecure-random"
        return resetToken;
    }

    // Negative: SecureRandom
    byte[] goodKey() {
        SecureRandom sr = new SecureRandom();
        byte[] k = new byte[32];
        sr.nextBytes(k);
        return k;
    }

    // Positive: trust-all manager
    static class TrustAll implements X509TrustManager {
        public void checkClientTrusted(X509Certificate[] c, String a) {}
        public void checkServerTrusted(X509Certificate[] c, String a) {} // want "java-tls-trust-all"
        public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
    }

    // Positive: host name verifier that returns true
    static class AnyHost implements HostnameVerifier {
        public boolean verify(String host, SSLSession s) { return true; } // want "java-tls-trust-all"
    }

    // Positive: lambda verifier
    void lambda() {
        HttpsURLConnection.setDefaultHostnameVerifier((h, s) -> true); // want "java-tls-trust-all"
    }

    // Negative: a real check
    static class Pinned implements HostnameVerifier {
        public boolean verify(String host, SSLSession s) { return host.equals("api.example.com"); }
    }

    // Positive: few PBKDF2 iterations
    PBEKeySpec kdf(char[] pw, byte[] salt) throws Exception {
        SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        return new PBEKeySpec(pw, salt, 10000, 256); // want "java-weak-kdf"
    }

    // Negative: suppressed on purpose
    Cipher legacy() throws Exception {
        return Cipher.getInstance("DESede"); // rewrap:ignore java-ecb-mode reading a 2009 archive format
    }
}
