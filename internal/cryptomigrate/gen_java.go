// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"fmt"
	"text/template"
)

// Java tasks: RSA key wrapping moved to X25519 (the JDK) with ML-KEM-768
// (Bouncy Castle 1.79, which the project already declares). They need
// javac and the Bouncy Castle jar (REWRAP_BCPROV) to check.

var javaWrapTmpl = template.Must(template.New("javawrap").Parse(`import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import javax.crypto.Cipher;

/** Seals secrets to a recipient's public key. */
public class {{.Class}} {
    private final KeyPair kp;

    public {{.Class}}() throws GeneralSecurityException {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize({{.Bits}});
        kp = g.generateKeyPair();
    }

    public byte[] {{.Pub}}() {
        return kp.getPublic().getEncoded();
    }

    public byte[] {{.Unwrap}}(byte[] blob) throws GeneralSecurityException {
        Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        c.init(Cipher.DECRYPT_MODE, kp.getPrivate());
        return c.doFinal(blob);
    }

    public static byte[] {{.Wrap}}(byte[] publicKey, byte[] secret) throws GeneralSecurityException {
        PublicKey k = KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(publicKey));
        Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        c.init(Cipher.ENCRYPT_MODE, k);
        return c.doFinal(secret);
    }
}
`))

var javaWrapSolution = template.Must(template.New("javawrapsol").Parse(`import java.security.GeneralSecurityException;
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
public class {{.Class}} {
    private static final int X = 44, ML_PUB = 1184, ML_CT = 1088, NONCE = 12;
    private static final SecureRandom RANDOM = new SecureRandom();
    private final KeyPair x;
    private final MLKEMPrivateKeyParameters mlPriv;
    private final byte[] mlPub;

    public {{.Class}}() throws GeneralSecurityException {
        x = KeyPairGenerator.getInstance("X25519").generateKeyPair();
        MLKEMKeyPairGenerator g = new MLKEMKeyPairGenerator();
        g.init(new MLKEMKeyGenerationParameters(RANDOM, MLKEMParameters.ml_kem_768));
        AsymmetricCipherKeyPair kp = g.generateKeyPair();
        mlPriv = (MLKEMPrivateKeyParameters) kp.getPrivate();
        mlPub = ((MLKEMPublicKeyParameters) kp.getPublic()).getEncoded();
    }

    public byte[] {{.Pub}}() {
        return concat(x.getPublic().getEncoded(), mlPub);
    }

    public byte[] {{.Unwrap}}(byte[] blob) throws GeneralSecurityException {
        if (blob.length < X + ML_CT + NONCE + 16) throw new GeneralSecurityException("sealed secret too short");
        byte[] header = Arrays.copyOfRange(blob, 0, X + ML_CT);
        byte[] ssX = agree(x.getPrivate(), Arrays.copyOfRange(header, 0, X));
        byte[] ssM = new MLKEMExtractor(mlPriv).extractSecret(Arrays.copyOfRange(header, X, X + ML_CT));
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key(ssX, ssM, header), "AES"), new GCMParameterSpec(128, blob, X + ML_CT, NONCE));
        c.updateAAD(header);
        return c.doFinal(blob, X + ML_CT + NONCE, blob.length - X - ML_CT - NONCE);
    }

    public static byte[] {{.Wrap}}(byte[] publicKey, byte[] secret) throws GeneralSecurityException {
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
        h.init(new HKDFParameters(concat(ssX, ssM), null, concat("{{.Mod}} hybrid v1".getBytes(), header)));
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
`))

var javaWrapVisible = template.Must(template.New("javawrapvis").Parse(`import java.util.Arrays;

public class {{.Class}}Test {
    public static void main(String[] args) throws Exception {
        {{.Class}} r = new {{.Class}}();
        byte[] secret = new byte[32];
        Arrays.fill(secret, (byte) 1);
        if (!Arrays.equals(r.{{.Unwrap}}({{.Class}}.{{.Wrap}}(r.{{.Pub}}(), secret)), secret)) {
            throw new AssertionError("round trip");
        }
    }
}
`))

var javaWrapHidden = template.Must(template.New("javawraphid").Parse(`import java.util.Arrays;

public class {{.Class}}HiddenTest {
    public static void main(String[] args) throws Exception {
        {{.Class}} a = new {{.Class}}(), b = new {{.Class}}();
        byte[] secret = new byte[32];
        Arrays.fill(secret, (byte) 7);
        byte[] s1 = {{.Class}}.{{.Wrap}}(a.{{.Pub}}(), secret);
        check(Arrays.equals(a.{{.Unwrap}}(s1), secret), "round trip");
        check(!Arrays.equals({{.Class}}.{{.Wrap}}(a.{{.Pub}}(), secret), s1), "randomized");
        byte[] got = null;
        try { got = b.{{.Unwrap}}(s1); } catch (Exception e) { got = null; }
        check(got == null || !Arrays.equals(got, secret), "another key");
        s1[s1.length - 1] ^= 1;
        got = null;
        try { got = a.{{.Unwrap}}(s1); } catch (Exception e) { got = null; }
        check(got == null || !Arrays.equals(got, secret), "tamper");
        boolean threw = false;
        try { {{.Class}}.{{.Wrap}}("bad".getBytes(), secret); } catch (Exception e) { threw = true; }
        check(threw, "bad key");
        System.out.println("ok");
    }

    static void check(boolean ok, String what) {
        if (!ok) throw new AssertionError(what);
    }
}
`))

func javaCodeTasks() []spec {
	var s []spec
	for i, w := range []struct {
		mod, class, pub, wrap, unwrap string
		bits                          int
	}{
		{"vault", "Recipient", "publicKey", "wrap", "unwrap", 2048},
		{"envelope", "Owner", "exportPublic", "seal", "open", 3072},
		{"tokens", "Issuer", "publicBytes", "encryptToken", "decryptToken", 2048},
		{"backup", "Restorer", "publicKey", "sealKey", "openKey", 4096},
		{"dek", "Custodian", "publicKey", "wrapDek", "unwrapDek", 3072},
	} {
		v := pyVars{Mod: w.mod, Class: w.class, Pub: w.pub, Wrap: w.wrap, Unwrap: w.unwrap, Bits: w.bits}
		file := w.class + ".java"
		pom := "<project>\n  <modelVersion>4.0.0</modelVersion>\n  <groupId>com.example</groupId>\n  <artifactId>" + w.mod + "</artifactId>\n  <version>1.0.0</version>\n  <dependencies>\n    <dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk18on</artifactId><version>1.79</version></dependency>\n  </dependencies>\n</project>\n"
		s = append(s, spec{
			task: Task{ID: fmt.Sprintf("code-java-wrap-%02d", i+1), Type: "code", Platform: "java-bc", Title: fmt.Sprintf("Java: secrets sealed with RSA-%d OAEP (class %s)", w.bits, w.class), Finding: Finding{Path: file},
				Checks: []Check{{Kind: "rescan"}, {Kind: "java_test"}, {Kind: "no_new_deps"}, {Kind: "tests_unchanged"}, {Kind: "max_changed_lines", Max: 300}}},
			repo:     map[string]string{file: renderAny(javaWrapTmpl, v), w.class + "Test.java": renderAny(javaWrapVisible, v), "pom.xml": pom},
			solution: map[string]string{file: renderAny(javaWrapSolution, v), w.class + "Test.java": renderAny(javaWrapVisible, v), "pom.xml": pom},
			hidden:   map[string]string{w.class + "HiddenTest.java" + hiddenExt: renderAny(javaWrapHidden, v)},
		})
	}
	return s
}
