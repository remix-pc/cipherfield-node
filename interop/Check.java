import io.github.remixpc.cripta.*;
import java.io.*;
import java.time.Instant;
import java.util.*;
import static java.nio.charset.StandardCharsets.UTF_8;

class Check {
    static class Store implements SubjectKeyStore {
        final Map<String, String> entries = new HashMap<>();
        public Optional<String> load(String id) { return Optional.ofNullable(entries.get(id)); }
        public boolean saveIfAbsent(String id, String data) { return entries.putIfAbsent(id, data) == null; }
        public boolean delete(String id) { return entries.remove(id) != null; }
    }

    static final Map<String, byte[]> input = new HashMap<>();
    static String get(String name) { return new String(input.get(name), UTF_8); }
    static void send(String name, byte[] value) {
        System.out.println("RESULT " + name + " " + Base64.getEncoder().encodeToString(value));
    }
    static void send(String name, String value) { send(name, value.getBytes(UTF_8)); }
    static void check(boolean ok, String name) {
        if (!ok) throw new AssertionError("Node -> Java: " + name);
    }

    public static void main(String[] args) throws Exception {
        var reader = new BufferedReader(new InputStreamReader(System.in, UTF_8));
        for (String line; (line = reader.readLine()) != null;) {
            var parts = line.split(" ", 2);
            input.put(parts[0], Base64.getDecoder().decode(parts[1]));
        }
        var builder = StaticKeyProvider.builder();
        for (Purpose p : Purpose.values()) {
            builder.keyset(p, Keysets.fromJson(get(p.name()), p, null, true));
        }
        var keys = builder.build();
        var master = MasterKey.fromBase64(get("master"));
        var opened = Keysets.fromJson(get("wrapped"), Purpose.AEAD, master, false);
        var fields = new FieldCipher(StaticKeyProvider.builder().keyset(Purpose.AEAD, opened).build());
        send("wrapped", Keysets.toEncryptedJson(keys.keyset(Purpose.AEAD), master, Purpose.AEAD));
        String ctx = "Cliente.nome", text = get("text");
        byte[] bytes = input.get("bytes");
        check(text.equals(fields.decrypt(get("field"), ctx)), "field");
        check(Arrays.equals(bytes, fields.decryptBytes(input.get("binary"), ctx)), "binary");
        send("field", fields.encrypt(text, ctx));
        check(get("json").equals(fields.decrypt(get("jsonField"), "json:" + ctx)), "JSON");
        send("jsonField", fields.encrypt(get("json"), "json:" + ctx));
        send("legacyJson", fields.encrypt(get("json"), ctx));
        send("binary", fields.encryptBytes(bytes, ctx));
        var det = new DeterministicCipher(keys);
        check(text.equals(det.decrypt(get("det"), ctx)), "deterministic");
        send("det", det.encrypt(text, ctx));
        var index = new BlindIndexer(keys);
        send("index", index.index(ctx, text, Normalize.LOWER_TRIM));
        send("search", index.searchTokens(ctx, text, SearchKind.WORD_PREFIXES, Normalize.FOLD, 3, 8, 8));
        var rows = new RowTagger(keys);
        check(rows.verify(get("legacyTag"), "Cliente", 7L, List.of(new byte[]{97})), "legacy tag");
        check(rows.verify(get("tag"), "Cliente", 7L, List.of(bytes)), "row tag");
        send("tag", rows.tag("Cliente", 7L, List.of(bytes)));
        var tokens = new TokenService(keys);
        check(text.equals(tokens.verify(get("token"), ctx)), "token");
        send("token", tokens.sign(text, Instant.parse("2100-01-01T00:00:00Z"), ctx));
        send("hash", tokens.hash(text));
        var passwords = new PasswordHasher();
        check(passwords.verify(text, get("password")), "password");
        send("password", passwords.hash(text));
        var streams = new StreamCipher(keys);
        for (int length : new int[]{0, 4040, 4041, bytes.length}) {
            var name = "stream" + length;
            var data = Arrays.copyOf(bytes, length);
            try (var in = streams.decrypting(new ByteArrayInputStream(input.get(name)), ctx)) {
                check(Arrays.equals(data, in.readAllBytes()), name);
            }
            var buffer = new ByteArrayOutputStream();
            try (var out = streams.encrypting(buffer, ctx)) { out.write(data); }
            send(name, buffer.toByteArray());
        }
        var store = new Store();
        var subjects = new Store();
        store.saveIfAbsent("acme", get("tenantKey"));
        subjects.saveIfAbsent("ana", get("subjectKey"));
        var tenant = new TenantCipher(keys, store);
        var subject = new SubjectCipher(keys, subjects);
        check(Arrays.equals(bytes, tenant.decryptBytes("acme", input.get("tenantBinary"), ctx)), "tenant binary");
        send("tenantBinary", tenant.encryptBytes("beta", bytes, ctx));
        check(text.equals(tenant.decrypt("acme", get("tenant"), ctx)), "tenant");
        check(text.equals(subject.decrypt("ana", get("subject"), ctx)), "subject");
        send("tenant", tenant.encrypt("beta", text, ctx));
        send("subject", subject.encrypt("bia", text, ctx));
        send("tenantKey", store.load("beta").orElseThrow());
        send("subjectKey", subjects.load("bia").orElseThrow());
    }
}
