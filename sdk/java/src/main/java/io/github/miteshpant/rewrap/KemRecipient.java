package io.github.miteshpant.rewrap;

/** Wraps data keys to a KEM public key. */
public final class KemRecipient implements Wrapper {
    private final Kem kem;
    private final String kid;
    private final byte[] publicKey;

    public KemRecipient(Kem kem, String kid, byte[] publicKey) {
        this.kem = kem;
        this.kid = kid;
        this.publicKey = publicKey.clone();
    }

    @Override
    public Recipient wrap(byte[] dek) {
        Kem.Encapsulated e = kem.encapsulate(publicKey);
        byte[] wrapped = Crypto.gcmSeal(e.sharedSecret(), new byte[12], dek, ("rewrap/v1/wrap/" + kem.name()).getBytes());
        return new Recipient(kem.name(), kid, e.enc(), wrapped);
    }
}
