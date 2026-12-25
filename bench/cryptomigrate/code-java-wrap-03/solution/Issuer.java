import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.SecretWithEncapsulation;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.params.HKDFParameters;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMExtractor;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMGenerator;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyPairGenerator;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters;

/** Seals secrets to a hybrid X25519 + ML-KEM-768 key: safe while either holds. */
public class Issuer {
    private static final int X = 44, ML_PUB = 1184, ML_CT = 1088, NONCE = 12;
    private static final SecureRandom RANDOM = new SecureRandom();
    private final KeyPair x;
    private final MLKEMPrivateKeyParameters mlPriv;
    private final byte[] mlPub;

    public Issuer() throws GeneralSecurityException {
        x = KeyPairGenerator.getInstance("X25519").generateKeyPair();
        MLKEMKeyPairGenerator g = new MLKEMKeyPairGenerator();
        g.init(new MLKEMKeyGenerationParameters(RANDOM, MLKEMParameters.ml_kem_768));
        AsymmetricCipherKeyPair kp = g.generateKeyPair();
        mlPriv = (MLKEMPrivateKeyParameters) kp.getPrivate();
        mlPub = ((MLKEMPublicKeyParameters) kp.getPublic()).getEncoded();
    }

    public byte[] publicBytes() {
        return concat(x.getPublic().getEncoded(), mlPub);
    }

    public byte[] decryptToken(byte[] blob) throws GeneralSecurityException {
        if (blob.length < X + ML_CT + NONCE + 16) throw new GeneralSecurityException("sealed secret too short");
        byte[] header = Arrays.copyOfRange(blob, 0, X + ML_CT);
        byte[] ssX = agree(x.getPrivate(), Arrays.copyOfRange(header, 0, X));
        byte[] ssM = new MLKEMExtractor(mlPriv).extractSecret(Arrays.copyOfRange(header, X, X + ML_CT));
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key(ssX, ssM, header), "AES"), new GCMParameterSpec(128, blob, X + ML_CT, NONCE));
        c.updateAAD(header);
        return c.doFinal(blob, X + ML_CT + NONCE, blob.length - X - ML_CT - NONCE);
    }

    public static byte[] encryptToken(byte[] publicKey, byte[] secret) throws GeneralSecurityException {
        if (publicKey.length != X + ML_PUB) throw new GeneralSecurityException("not a hybrid public key");
        KeyPair eph = KeyPairGenerator.getInstance("X25519").generateKeyPair();
        byte[] ssX = agree(eph.getPrivate(), Arrays.copyOfRange(publicKey, 0, X));
        SecretWithEncapsulation enc = new MLKEMGenerator(RANDOM).generateEncapsulated(
            new MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_768, Arrays.copyOfRange(publicKey, X, X + ML_PUB)));
        byte[] header = concat(eph.getPublic().getEncoded(), enc.getEncapsulation());
        byte[] nonce = new byte[NONCE];
        RANDOM.nextBytes(nonce);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key(ssX, enc.getSecret(), header), "AES"), new GCMParameterSpec(128, nonce));
        c.updateAAD(header);
        return concat(concat(header, nonce), c.doFinal(secret));
    }

    private static byte[] agree(java.security.PrivateKey priv, byte[] peerEncoded) throws GeneralSecurityException {
        PublicKey peer = KeyFactory.getInstance("X25519").generatePublic(new X509EncodedKeySpec(peerEncoded));
        KeyAgreement ka = KeyAgreement.getInstance("X25519");
        ka.init(priv);
        ka.doPhase(peer, true);
        return ka.generateSecret();
    }

    private static byte[] key(byte[] ssX, byte[] ssM, byte[] header) {
        HKDFBytesGenerator h = new HKDFBytesGenerator(new SHA256Digest());
        h.init(new HKDFParameters(concat(ssX, ssM), null, concat("tokens hybrid v1".getBytes(), header)));
        byte[] k = new byte[32];
        h.generateBytes(k, 0, k.length);
        return k;
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] out = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }
}
