package io.github.miteshpant.rewrap;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** The RWP v1 ciphertext format (spec/RWP-v1.md). */
public final class Rwp {
    private Rwp() {}

    public static final byte[] MAGIC = {'R', 'W', 'P', 1};
    public static final String AEAD = "AES-256-GCM";
    public static final int DEFAULT_CHUNK = 64 * 1024;
    static final int MIN_CHUNK = 16, MAX_CHUNK = 16 * 1024 * 1024, MAX_HEADER = 1 << 20, TAG = 16, MAC = 32;

    public record Decrypted(Header header, byte[] plaintext) {}

    private record Raw(Header header, byte[] authed, byte[] mac, int end) {}

    private record Opened(Header header, byte[] dek, int end) {}

    static byte[] nonce(long counter, boolean last) {
        ByteBuffer b = ByteBuffer.allocate(12);
        b.position(3);
        b.putLong(counter);
        b.put((byte) (last ? 1 : 0));
        return b.array();
    }

    private static String b64(byte[] b) { return Base64.getEncoder().encodeToString(b); }

    private static byte[] unb64(JsonElement e) {
        return e == null || e.isJsonNull() ? new byte[0] : Base64.getDecoder().decode(e.getAsString());
    }

    static byte[] headerJson(Header h) {
        JsonObject o = new JsonObject();
        o.addProperty("v", h.version());
        o.addProperty("policy", h.policy());
        o.addProperty("aead", h.aead());
        o.addProperty("chunk", h.chunk());
        o.addProperty("salt", b64(h.salt()));
        if (h.created() != null && !h.created().isEmpty()) o.addProperty("created", h.created());
        JsonArray rs = new JsonArray();
        for (Recipient r : h.recipients()) {
            JsonObject ro = new JsonObject();
            ro.addProperty("type", r.type());
            if (r.kid() != null && !r.kid().isEmpty()) ro.addProperty("kid", r.kid());
            if (r.enc() != null && r.enc().length > 0) ro.addProperty("enc", b64(r.enc()));
            ro.addProperty("wrapped", b64(r.wrapped()));
            rs.add(ro);
        }
        o.add("recipients", rs);
        if (h.meta() != null && !h.meta().isEmpty()) {
            JsonObject m = new JsonObject();
            h.meta().forEach(m::addProperty);
            o.add("meta", m);
        }
        return o.toString().getBytes(StandardCharsets.UTF_8);
    }

    static byte[] writeHeader(Header h, byte[] dek) {
        byte[] js = headerJson(h);
        if (js.length > MAX_HEADER) throw new RwpException("rwp: header too large");
        byte[] authed = Kems.concat(MAGIC, ByteBuffer.allocate(4).putInt(js.length).array(), js);
        return Kems.concat(authed, Crypto.hmac(Crypto.hkdf32(dek, h.salt(), "rewrap/v1/header"), authed));
    }

    public static boolean isRwp(byte[] b) { return b.length >= 4 && Arrays.equals(Arrays.copyOf(b, 4), MAGIC); }

    public static int headerLength(byte[] b) {
        if (b.length < 8 || !isRwp(b)) throw new RwpException.NotRwp("rwp: not an RWP v1 file");
        return 8 + ByteBuffer.wrap(b, 4, 4).getInt() + MAC;
    }

    private static Raw parse(byte[] b) {
        if (b.length < 8 || !isRwp(b)) throw new RwpException.NotRwp("rwp: not an RWP v1 file");
        long n = Integer.toUnsignedLong(ByteBuffer.wrap(b, 4, 4).getInt());
        if (n == 0 || n > MAX_HEADER || b.length < 8 + n + MAC) throw new RwpException.NotRwp("rwp: truncated header");
        int len = (int) n;
        JsonObject o;
        try {
            o = JsonParser.parseString(new String(b, 8, len, StandardCharsets.UTF_8)).getAsJsonObject();
        } catch (RuntimeException e) {
            throw new RwpException.NotRwp("rwp: bad header");
        }
        List<Recipient> rs = new ArrayList<>();
        if (o.has("recipients")) {
            for (JsonElement e : o.getAsJsonArray("recipients")) {
                JsonObject r = e.getAsJsonObject();
                rs.add(new Recipient(r.get("type").getAsString(), r.has("kid") ? r.get("kid").getAsString() : "", unb64(r.get("enc")), unb64(r.get("wrapped"))));
            }
        }
        Map<String, String> meta = new LinkedHashMap<>();
        if (o.has("meta")) o.getAsJsonObject("meta").entrySet().forEach(e -> meta.put(e.getKey(), e.getValue().getAsString()));
        Header h = new Header(o.has("v") ? o.get("v").getAsInt() : 0, o.has("policy") ? o.get("policy").getAsString() : "",
                o.has("aead") ? o.get("aead").getAsString() : "", o.has("chunk") ? o.get("chunk").getAsInt() : 0, unb64(o.get("salt")),
                o.has("created") ? o.get("created").getAsString() : "", rs, meta);
        if (h.version() != 1) throw new RwpException("rwp: unsupported version " + h.version());
        if (!AEAD.equals(h.aead())) throw new RwpException("rwp: unsupported AEAD");
        if (h.chunk() < MIN_CHUNK || h.chunk() > MAX_CHUNK) throw new RwpException("rwp: invalid chunk size");
        if (h.salt().length != 16) throw new RwpException("rwp: invalid salt");
        if (rs.isEmpty()) throw new RwpException("rwp: no recipients");
        return new Raw(h, Arrays.copyOfRange(b, 0, 8 + len), Arrays.copyOfRange(b, 8 + len, 8 + len + MAC), 8 + len + MAC);
    }

    private static Opened open(byte[] b, List<? extends Unwrapper> ids) {
        Raw raw = parse(b);
        for (Recipient r : raw.header().recipients()) {
            for (Unwrapper id : ids) {
                byte[] dek = id.unwrap(r);
                if (dek == null) continue;
                byte[] want = Crypto.hmac(Crypto.hkdf32(dek, raw.header().salt(), "rewrap/v1/header"), raw.authed());
                if (!Crypto.constantTimeEquals(want, raw.mac())) throw new RwpException.HeaderMac("rwp: header authentication failed");
                return new Opened(raw.header(), dek, raw.end());
            }
        }
        throw new RwpException.NoIdentity("rwp: no identity can unwrap this file");
    }

    /** Parses the header without keys. Not authenticated: inventory only. */
    public static Header readHeader(byte[] b) { return parse(b).header(); }

    public static byte[] encrypt(byte[] plaintext, List<? extends Wrapper> recipients, String policy, Map<String, String> meta, int chunk) {
        if (recipients.isEmpty()) throw new RwpException("rwp: at least one recipient is required");
        if (chunk < MIN_CHUNK || chunk > MAX_CHUNK) throw new RwpException("rwp: chunk size out of range");
        byte[] dek = new byte[32], salt = new byte[16];
        Kems.RANDOM.nextBytes(dek);
        Kems.RANDOM.nextBytes(salt);
        List<Recipient> rs = new ArrayList<>();
        for (Wrapper w : recipients) rs.add(w.wrap(dek));
        Header h = new Header(1, policy, AEAD, chunk, salt, Instant.now().truncatedTo(ChronoUnit.SECONDS).toString(), rs, meta == null ? Map.of() : meta);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes(writeHeader(h, dek));
        byte[] key = Crypto.hkdf32(dek, salt, "rewrap/v1/payload");
        for (int off = 0, i = 0; ; off += chunk, i++) {
            boolean last = off + chunk >= plaintext.length;
            byte[] piece = Arrays.copyOfRange(plaintext, off, Math.min(off + chunk, plaintext.length));
            out.writeBytes(Crypto.gcmSeal(key, nonce(i, last), piece, null));
            if (last) break;
        }
        return out.toByteArray();
    }

    public static byte[] encrypt(byte[] plaintext, List<? extends Wrapper> recipients, String policy) {
        return encrypt(plaintext, recipients, policy, Map.of(), DEFAULT_CHUNK);
    }

    public static Decrypted decrypt(byte[] ciphertext, List<? extends Unwrapper> ids) {
        Opened o = open(ciphertext, ids);
        byte[] key = Crypto.hkdf32(o.dek(), o.header().salt(), "rewrap/v1/payload");
        int size = o.header().chunk() + TAG;
        int bodyLen = ciphertext.length - o.end();
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (int off = 0, i = 0; ; off += size, i++) {
            int n = Math.min(size, bodyLen - off);
            boolean last = off + size >= bodyLen;
            if (n < TAG || (last && n == TAG && i > 0)) throw new RwpException.Payload("rwp: payload truncated");
            byte[] pt = Crypto.gcmOpen(key, nonce(i, last), Arrays.copyOfRange(ciphertext, o.end() + off, o.end() + off + n), null);
            if (pt == null) throw new RwpException.Payload("rwp: payload authentication failed");
            out.writeBytes(pt);
            if (last) break;
        }
        return new Decrypted(o.header(), out.toByteArray());
    }

    /** Replaces recipients and policy; the payload is copied unchanged. */
    public static byte[] rewrap(byte[] ciphertext, List<? extends Unwrapper> ids, List<? extends Wrapper> recipients, String policy) {
        if (recipients.isEmpty()) throw new RwpException("rwp: at least one recipient is required");
        Opened o = open(ciphertext, ids);
        List<Recipient> rs = new ArrayList<>();
        for (Wrapper w : recipients) rs.add(w.wrap(o.dek()));
        Header h = o.header();
        Header next = new Header(1, policy, h.aead(), h.chunk(), h.salt(), h.created(), rs, h.meta());
        return Kems.concat(writeHeader(next, o.dek()), Arrays.copyOfRange(ciphertext, o.end(), ciphertext.length));
    }
}
