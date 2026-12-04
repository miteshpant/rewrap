package io.github.miteshpant.rewrap;

import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;

/** Local keyring, file-compatible with the Go CLI (~/.rewrap/keyring.json). */
public final class Keyring {
    public record Key(String kid, String scheme, byte[] publicKey, byte[] privateKey, String label, String created, String status) {}

    private final Path path;
    private final List<Key> keys;

    private Keyring(Path path, List<Key> keys) {
        this.path = path;
        this.keys = keys;
    }

    public static Path defaultPath() {
        String env = System.getenv("REWRAP_KEYRING");
        return env != null && !env.isEmpty() ? Path.of(env) : Path.of(System.getProperty("user.home"), ".rewrap", "keyring.json");
    }

    public static String kidFor(String scheme, byte[] pub) {
        try {
            MessageDigest d = MessageDigest.getInstance("SHA-256");
            d.update(scheme.getBytes(StandardCharsets.UTF_8));
            d.update((byte) 0);
            d.update(pub);
            return "rk_" + HexFormat.of().formatHex(d.digest()).substring(0, 16);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    public static Keyring open(Path path) throws IOException {
        List<Key> keys = new ArrayList<>();
        if (Files.exists(path)) {
            JsonObject o = JsonParser.parseString(Files.readString(path)).getAsJsonObject();
            JsonArray arr = o.has("keys") && !o.get("keys").isJsonNull() ? o.getAsJsonArray("keys") : new JsonArray();
            for (JsonElement e : arr) {
                JsonObject k = e.getAsJsonObject();
                byte[] pub = Base64.getDecoder().decode(k.get("public").getAsString());
                byte[] priv = k.has("private") ? Base64.getDecoder().decode(k.get("private").getAsString()) : new byte[0];
                Key key = new Key(k.get("kid").getAsString(), k.get("scheme").getAsString(), pub, priv,
                        k.has("label") ? k.get("label").getAsString() : "", k.has("created") ? k.get("created").getAsString() : "",
                        k.has("status") ? k.get("status").getAsString() : "active");
                if (!kidFor(key.scheme(), pub).equals(key.kid())) throw new RwpException("keyring: key " + key.kid() + ": KID does not match");
                keys.add(key); // signing keys and other schemes are kept but not used here
            }
        }
        return new Keyring(path, keys);
    }

    public static Keyring open() throws IOException { return open(defaultPath()); }

    public Key generate(String scheme, String label) {
        Kem kem = Kems.lookup(scheme);
        Kem.KeyPair kp = kem.generateKey();
        Key k = new Key(kidFor(scheme, kp.publicKey()), scheme, kp.publicKey(), kp.privateKey(), label,
                Instant.now().truncatedTo(ChronoUnit.SECONDS).toString(), "active");
        keys.add(k);
        return k;
    }

    public void save() throws IOException {
        Files.createDirectories(path.toAbsolutePath().getParent());
        JsonArray arr = new JsonArray();
        for (Key k : keys) {
            JsonObject o = new JsonObject();
            o.addProperty("kid", k.kid());
            o.addProperty("scheme", k.scheme());
            if (!k.label().isEmpty()) o.addProperty("label", k.label());
            o.addProperty("public", Base64.getEncoder().encodeToString(k.publicKey()));
            if (k.privateKey().length > 0) o.addProperty("private", Base64.getEncoder().encodeToString(k.privateKey()));
            o.addProperty("created", k.created());
            o.addProperty("status", k.status());
            arr.add(o);
        }
        JsonObject root = new JsonObject();
        root.addProperty("version", 1);
        root.add("keys", arr);
        Path tmp = path.resolveSibling(path.getFileName() + ".tmp");
        Files.writeString(tmp, new GsonBuilder().setPrettyPrinting().create().toJson(root));
        try {
            Files.setPosixFilePermissions(tmp, PosixFilePermissions.fromString("rw-------"));
        } catch (UnsupportedOperationException ignored) {
            // non-POSIX file systems
        }
        Files.move(tmp, path, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
    }

    public Key active(String scheme) {
        for (int i = keys.size() - 1; i >= 0; i--) {
            Key k = keys.get(i);
            if (k.scheme().equals(scheme) && k.status().equals("active") && k.privateKey().length > 0) return k;
        }
        throw new RwpException("keyring: no active " + scheme + " key (run `rewrap keygen`)");
    }

    public KemRecipient recipient(Key k) { return new KemRecipient(Kems.lookup(k.scheme()), k.kid(), k.publicKey()); }

    public List<Unwrapper> identities() {
        List<Unwrapper> ids = new ArrayList<>();
        for (Key k : keys) {
            if (k.privateKey().length == 0) continue;
            if (!Arrays.asList("X25519MLKEM768", "X25519").contains(k.scheme())) continue;
            ids.add(new KemIdentity(Kems.lookup(k.scheme()), k.kid(), k.privateKey()));
        }
        return ids;
    }

    public List<Key> keys() { return List.copyOf(keys); }
}
