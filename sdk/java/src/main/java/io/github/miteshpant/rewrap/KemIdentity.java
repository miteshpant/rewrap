package io.github.miteshpant.rewrap;

/** Unwraps data keys with a KEM private key. */
public final class KemIdentity implements Unwrapper {
    private final Kem kem;
    private final String kid;
    private final byte[] privateKey;

    public KemIdentity(Kem kem, String kid, byte[] privateKey) {
        this.kem = kem;
        this.kid = kid;
        this.privateKey = privateKey.clone();
    }

    @Override
    public byte[] unwrap(Recipient r) {
        if (!r.type().equals(kem.name())) return null;
        if (kid != null && !kid.isEmpty() && r.kid() != null && !r.kid().isEmpty() && !r.kid().equals(kid)) return null;
        try {
            byte[] ss = kem.decapsulate(privateKey, r.enc());
            byte[] dek = Crypto.gcmOpen(ss, new byte[12], r.wrapped(), ("rewrap/v1/wrap/" + r.type()).getBytes());
            return dek != null && dek.length == 32 ? dek : null;
        } catch (RuntimeException e) {
            return null;
        }
    }
}
