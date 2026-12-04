package io.github.miteshpant.rewrap;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;
import org.bouncycastle.crypto.SecretWithEncapsulation;
import org.bouncycastle.crypto.agreement.X25519Agreement;
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.X25519PublicKeyParameters;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMExtractor;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMGenerator;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters;

/** The KEM schemes of RWP v1 (X25519MLKEM768 and X25519). */
public final class Kems {
    private Kems() {}

    static final SecureRandom RANDOM = new SecureRandom();

    static byte[] concat(byte[]... parts) {
        int n = 0;
        for (byte[] p : parts) n += p.length;
        byte[] out = new byte[n];
        int o = 0;
        for (byte[] p : parts) {
            System.arraycopy(p, 0, out, o, p.length);
            o += p.length;
        }
        return out;
    }

    static byte[] combine(String label, byte[]... parts) {
        try {
            MessageDigest d = MessageDigest.getInstance("SHA3-256");
            d.update(label.getBytes(StandardCharsets.UTF_8));
            for (byte[] p : parts) d.update(p);
            return d.digest();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    static byte[] x25519Public(byte[] priv) {
        return new X25519PrivateKeyParameters(priv, 0).generatePublicKey().getEncoded();
    }

    static byte[] x25519(byte[] priv, byte[] pub) {
        X25519Agreement a = new X25519Agreement();
        a.init(new X25519PrivateKeyParameters(priv, 0));
        byte[] out = new byte[32];
        a.calculateAgreement(new X25519PublicKeyParameters(pub, 0), out, 0);
        return out;
    }

    static byte[] randomX25519() {
        return new X25519PrivateKeyParameters(RANDOM).getEncoded();
    }

    static void checkLen(byte[] b, int n, String what) {
        if (b == null || b.length != n) throw new IllegalArgumentException("kem: wrong " + what + " size");
    }

    /** X25519 + ML-KEM-768, combined X-Wing style. Post-quantum. */
    public static final Kem HYBRID = new Kem() {
        static final String LABEL = "rewrap/v1/kem/X25519MLKEM768";

        public String name() { return "X25519MLKEM768"; }
        public boolean postQuantum() { return true; }

        MLKEMPrivateKeyParameters dk(byte[] seed) {
            return new MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_768, seed);
        }

        public KeyPair generateKey() {
            byte[] xs = randomX25519();
            byte[] seed = new byte[64];
            RANDOM.nextBytes(seed);
            byte[] priv = concat(xs, seed);
            return new KeyPair(publicKey(priv), priv);
        }

        public byte[] publicKey(byte[] priv) {
            checkLen(priv, 96, "private key");
            return concat(x25519Public(Arrays.copyOfRange(priv, 0, 32)), dk(Arrays.copyOfRange(priv, 32, 96)).getPublicKey());
        }

        public Encapsulated encapsulate(byte[] pub) {
            checkLen(pub, 32 + 1184, "public key");
            byte[] pkX = Arrays.copyOfRange(pub, 0, 32);
            byte[] eph = randomX25519();
            byte[] ssX = x25519(eph, pkX);
            SecretWithEncapsulation m = new MLKEMGenerator(RANDOM).generateEncapsulated(
                    new MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_768, Arrays.copyOfRange(pub, 32, pub.length)));
            byte[] ephPub = x25519Public(eph);
            return new Encapsulated(combine(LABEL, m.getSecret(), ssX, ephPub, pkX), concat(ephPub, m.getEncapsulation()));
        }

        public byte[] decapsulate(byte[] priv, byte[] enc) {
            checkLen(priv, 96, "private key");
            checkLen(enc, 32 + 1088, "encapsulation");
            byte[] xs = Arrays.copyOfRange(priv, 0, 32);
            byte[] ephPub = Arrays.copyOfRange(enc, 0, 32);
            byte[] ssX = x25519(xs, ephPub);
            byte[] ssM = new MLKEMExtractor(dk(Arrays.copyOfRange(priv, 32, 96))).extractSecret(Arrays.copyOfRange(enc, 32, enc.length));
            return combine(LABEL, ssM, ssX, ephPub, x25519Public(xs));
        }
    };

    /** Classical X25519. Quantum-vulnerable; for reading and upgrading legacy data. */
    public static final Kem X25519 = new Kem() {
        static final String LABEL = "rewrap/v1/kem/X25519";

        public String name() { return "X25519"; }
        public boolean postQuantum() { return false; }

        public KeyPair generateKey() {
            byte[] s = randomX25519();
            return new KeyPair(x25519Public(s), s);
        }

        public byte[] publicKey(byte[] priv) { return x25519Public(priv); }

        public Encapsulated encapsulate(byte[] pub) {
            checkLen(pub, 32, "public key");
            byte[] eph = randomX25519();
            byte[] ephPub = x25519Public(eph);
            return new Encapsulated(combine(LABEL, x25519(eph, pub), ephPub, pub), ephPub);
        }

        public byte[] decapsulate(byte[] priv, byte[] enc) {
            checkLen(enc, 32, "encapsulation");
            return combine(LABEL, x25519(priv, enc), enc, x25519Public(priv));
        }
    };

    public static Kem lookup(String name) {
        switch (name) {
            case "X25519MLKEM768": return HYBRID;
            case "X25519": return X25519;
            default: throw new IllegalArgumentException("kem: unknown scheme " + name);
        }
    }
}
