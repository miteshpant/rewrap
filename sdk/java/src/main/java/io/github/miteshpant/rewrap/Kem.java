package io.github.miteshpant.rewrap;

/** A key encapsulation scheme producing a 32-byte shared secret. */
public interface Kem {
    record KeyPair(byte[] publicKey, byte[] privateKey) {}
    record Encapsulated(byte[] sharedSecret, byte[] enc) {}

    String name();
    boolean postQuantum();
    KeyPair generateKey();
    byte[] publicKey(byte[] privateKey);
    Encapsulated encapsulate(byte[] publicKey);
    byte[] decapsulate(byte[] privateKey, byte[] enc);
}
