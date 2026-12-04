package io.github.miteshpant.rewrap;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** JDK primitives: AES-256-GCM, HMAC-SHA256 and HKDF (RFC 5869). */
final class Crypto {
    private Crypto() {}

    static byte[] gcmSeal(byte[] key, byte[] nonce, byte[] pt, byte[] aad) {
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
            if (aad != null) c.updateAAD(aad);
            return c.doFinal(pt);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Returns null when authentication fails. */
    static byte[] gcmOpen(byte[] key, byte[] nonce, byte[] ct, byte[] aad) {
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
            if (aad != null) c.updateAAD(aad);
            return c.doFinal(ct);
        } catch (AEADBadTagException e) {
            return null;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    static byte[] hmac(byte[] key, byte[]... data) {
        try {
            Mac m = Mac.getInstance("HmacSHA256");
            m.init(new SecretKeySpec(key.length == 0 ? new byte[32] : key, "HmacSHA256"));
            for (byte[] d : data) m.update(d);
            return m.doFinal();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    static byte[] hkdf32(byte[] ikm, byte[] salt, String info) {
        byte[] prk = hmac(salt, ikm);
        return hmac(prk, info.getBytes(java.nio.charset.StandardCharsets.UTF_8), new byte[] {1});
    }

    static boolean constantTimeEquals(byte[] a, byte[] b) { return MessageDigest.isEqual(a, b); }
}
