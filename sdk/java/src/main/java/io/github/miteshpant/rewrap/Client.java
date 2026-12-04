package io.github.miteshpant.rewrap;

import java.util.List;
import java.util.Map;

/** Encrypt and decrypt by policy name using a keyring. */
public final class Client {
    private final Keyring keyring;

    public Client(Keyring keyring) { this.keyring = keyring; }

    private Policies.Policy policy(String name) {
        Policies.Policy p = Policies.BUILTIN.get(name == null ? Policies.DEFAULT : name);
        if (p == null) throw new RwpException("unknown policy " + name + " (known: " + Policies.BUILTIN.keySet() + ")");
        return p;
    }

    public byte[] encrypt(byte[] data, String policy) {
        Policies.Policy p = policy(policy);
        return Rwp.encrypt(data, List.of(keyring.recipient(keyring.active(p.kem()))), p.name(), Map.of(), Rwp.DEFAULT_CHUNK);
    }

    public byte[] decrypt(byte[] ciphertext) { return Rwp.decrypt(ciphertext, keyring.identities()).plaintext(); }

    public byte[] rewrap(byte[] ciphertext, String policy) {
        Policies.Policy p = policy(policy);
        return Rwp.rewrap(ciphertext, keyring.identities(), List.of(keyring.recipient(keyring.active(p.kem()))), p.name());
    }

    public Policies.Compliance compliant(byte[] ciphertext, String policy) {
        return Policies.compliant(Rwp.readHeader(ciphertext), policy(policy).name());
    }
}
