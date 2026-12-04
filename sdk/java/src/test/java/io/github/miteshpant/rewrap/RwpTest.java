package io.github.miteshpant.rewrap;

import static org.junit.jupiter.api.Assertions.*;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class RwpTest {
    static final JsonObject VECTORS;

    static {
        try {
            VECTORS = JsonParser.parseString(Files.readString(Path.of("../../spec/vectors/rwp-v1.json"))).getAsJsonObject();
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    static byte[] b64(JsonElement e) {
        return e == null || e.isJsonNull() ? new byte[0] : Base64.getDecoder().decode(e.getAsString());
    }

    static List<Unwrapper> vectorIdentities() {
        List<Unwrapper> ids = new ArrayList<>();
        for (JsonElement k : VECTORS.getAsJsonArray("keys")) {
            JsonObject o = k.getAsJsonObject();
            ids.add(new KemIdentity(Kems.lookup(o.get("scheme").getAsString()), o.get("kid").getAsString(), b64(o.get("private"))));
        }
        return ids;
    }

    @Test
    void validVectorsDecrypt() {
        JsonArray valid = VECTORS.getAsJsonArray("valid");
        assertTrue(valid.size() >= 10);
        for (JsonElement e : valid) {
            JsonObject c = e.getAsJsonObject();
            Rwp.Decrypted d = Rwp.decrypt(b64(c.get("ciphertext")), vectorIdentities());
            assertArrayEquals(b64(c.get("plaintext")), d.plaintext(), c.get("name").getAsString());
            assertEquals(c.get("policy").getAsString(), d.header().policy());
        }
    }

    @Test
    void invalidVectorsAreRejected() {
        for (JsonElement e : VECTORS.getAsJsonArray("invalid")) {
            JsonObject c = e.getAsJsonObject();
            assertThrows(RwpException.class, () -> Rwp.decrypt(b64(c.get("ciphertext")), vectorIdentities()), c.get("name").getAsString());
        }
    }

    static KemRecipient[] pair(Kem k, String kid, KemIdentity[] out) {
        Kem.KeyPair kp = k.generateKey();
        out[0] = new KemIdentity(k, kid, kp.privateKey());
        return new KemRecipient[] {new KemRecipient(k, kid, kp.publicKey())};
    }

    @Test
    void roundTripAtChunkBoundaries() {
        KemIdentity[] id = new KemIdentity[1];
        KemRecipient[] r = pair(Kems.HYBRID, "k", id);
        SecureRandom rnd = new SecureRandom();
        for (int n : new int[] {0, 1, 63, 64, 65, 200, 70_000}) {
            byte[] pt = new byte[n];
            rnd.nextBytes(pt);
            byte[] ct = Rwp.encrypt(pt, List.of(r), "pq-hybrid", Map.of(), 64);
            assertArrayEquals(pt, Rwp.decrypt(ct, List.of(id[0])).plaintext(), "n=" + n);
        }
    }

    @Test
    void rewrapKeepsThePayload() {
        KemIdentity[] oldId = new KemIdentity[1];
        KemIdentity[] newId = new KemIdentity[1];
        KemRecipient[] oldR = pair(Kems.X25519, "legacy", oldId);
        KemRecipient[] newR = pair(Kems.HYBRID, "pq", newId);
        byte[] pt = new byte[5000];
        new SecureRandom().nextBytes(pt);
        byte[] ct = Rwp.encrypt(pt, List.of(oldR), "legacy-x25519", Map.of(), 256);
        byte[] re = Rwp.rewrap(ct, List.of(oldId[0]), List.of(newR), "pq-hybrid");
        assertArrayEquals(Arrays.copyOfRange(ct, Rwp.headerLength(ct), ct.length), Arrays.copyOfRange(re, Rwp.headerLength(re), re.length));
        assertArrayEquals(pt, Rwp.decrypt(re, List.of(newId[0])).plaintext());
        assertThrows(RwpException.NoIdentity.class, () -> Rwp.decrypt(re, List.of(oldId[0])));
        assertFalse(Policies.compliant(Rwp.readHeader(ct), "pq-hybrid").ok());
        assertTrue(Policies.compliant(Rwp.readHeader(re), "pq-hybrid").ok());
    }

    @Test
    void keyringAndClient(@TempDir Path dir) throws Exception {
        Path p = dir.resolve("keyring.json");
        Keyring kr = Keyring.open(p);
        Keyring.Key k = kr.generate("X25519MLKEM768", "java");
        kr.save();
        Keyring kr2 = Keyring.open(p);
        assertEquals(k.kid(), Keyring.kidFor("X25519MLKEM768", k.publicKey()));
        Client c = new Client(kr2);
        byte[] ct = c.encrypt("by policy".getBytes(StandardCharsets.UTF_8), "pq-hybrid-25y");
        assertEquals("by policy", new String(c.decrypt(ct), StandardCharsets.UTF_8));
        assertThrows(RwpException.class, () -> c.encrypt(new byte[1], "nope"));
    }

    @Test
    void interopWithGoCli(@TempDir Path dir) throws Exception {
        String bin = System.getenv("REWRAP_BIN");
        if (bin == null || bin.isEmpty()) {
            return; // set REWRAP_BIN to run
        }
        Path keyring = dir.resolve("keyring.json");
        run(bin, null, "keygen", "--keyring", keyring.toString());
        Client c = new Client(Keyring.open(keyring));
        byte[] fromJava = c.encrypt("from java".getBytes(StandardCharsets.UTF_8), "pq-hybrid");
        assertEquals("from java", new String(run(bin, fromJava, "decrypt", "--keyring", keyring.toString()), StandardCharsets.UTF_8));
        byte[] fromGo = run(bin, "from go".getBytes(StandardCharsets.UTF_8), "encrypt", "--keyring", keyring.toString(), "-p", "pq-hybrid-25y");
        assertEquals("from go", new String(c.decrypt(fromGo), StandardCharsets.UTF_8));
    }

    static byte[] run(String bin, byte[] stdin, String... args) throws Exception {
        List<String> cmd = new ArrayList<>(List.of(bin));
        cmd.addAll(List.of(args));
        Process p = new ProcessBuilder(cmd).start();
        if (stdin != null) {
            p.getOutputStream().write(stdin);
        }
        p.getOutputStream().close();
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        p.getInputStream().transferTo(out);
        assertTrue(p.waitFor(30, TimeUnit.SECONDS));
        assertEquals(0, p.exitValue(), new String(p.getErrorStream().readAllBytes(), StandardCharsets.UTF_8));
        return out.toByteArray();
    }
}
