package dev.kya.devkit;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Signature;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Consumer;
import tools.jackson.databind.json.JsonMapper;

/** Development stand-in for the passport authority. Keys live in memory; never use it in production. */
public final class DevAuthority implements AutoCloseable {

    static final JsonMapper JSON = JsonMapper.builder().build();
    private static final Base64.Encoder B64URL = Base64.getUrlEncoder().withoutPadding();

    private final KeyPair issuerKey = newKeyPair();
    private final Set<String> revoked = ConcurrentHashMap.newKeySet();
    private final Set<String> stepUp = ConcurrentHashMap.newKeySet();
    private final HttpServer server;
    private final String issuer;

    /** Starts the authority on 127.0.0.1; port 0 picks a free port. */
    public DevAuthority(int port) throws IOException {
        this(port, null);
    }

    /** @param publicIssuer the name to put into tokens, or null for the server's own address */
    public DevAuthority(int port, String publicIssuer) throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", port), 0);
        issuer = publicIssuer != null ? publicIssuer : "http://127.0.0.1:" + server.getAddress().getPort();
        serve("/.well-known/jwks.json", "application/json", () -> JSON.writeValueAsString(jwks()));
        serve("/v1/revocations", "application/jwt", this::revocationList);
        server.start();
    }

    public Map<String, Object> jwks() {
        return Map.of("keys", List.of(jwk(issuerKey)));
    }

    /** What the trust observer would trigger when the score is between 0.4 and 0.6. */
    public void requireStepUp(String passportId) {
        stepUp.add(passportId);
    }

    HttpServer server() {
        return server;
    }

    boolean isRevoked(String passportId) {
        return revoked.contains(passportId);
    }

    public String issuer() {
        return issuer;
    }

    /** A new task with its own key and a passport matching the design document's shopping example. */
    public DevTask issueTask(Consumer<Map<String, Object>> customizer) {
        KeyPair taskKey = newKeyPair();
        long now = Instant.now().getEpochSecond();
        String jti = "pp_" + UUID.randomUUID().toString().substring(0, 8);
        Map<String, Object> claims = map(
                "iss", issuer, "sub", "spiffe://kya.dev/ns/default/task/shop-7f3a", "aud", "kya:relying-parties",
                "jti", jti, "iat", now, "nbf", now, "exp", now + 7200,
                "cnf", map("jwk", jwk(taskKey)),
                "kya", map("ver", "0.2",
                        "task", map("atespace", "default", "name", "shop-7f3a", "gateway", "kya-egress-only"),
                        "principal", map("sub", "alper@cs.example.edu", "idp", "https://sso.example.edu",
                                "auth_time", now - 600, "org", "hacettepe-cs/design-team"),
                        "visa", map("hosts", List.of("shop.example.com", "api.llm.example"),
                                "actions", List.of(map("name", "catalog.read"),
                                        map("name", "order.create", "per_request", money(500),
                                                "total", money(1000), "approval_above", money(300)))),
                        "parent", null, "status", issuer + "/status/" + jti));
        customizer.accept(claims);
        return new DevTask(issuer, jti, taskKey, sign("JWT", claims));
    }

    public DevTask issueTask() {
        return issueTask(claims -> { });
    }

    /** The grant the real authority would sign after the principal approves in the console. */
    public String approve(String passportId, String requestDigest) {
        long now = Instant.now().getEpochSecond();
        return sign("kya-approval+jwt", map("iss", issuer, "aud", "kya:relying-parties",
                "jti", "ag_" + UUID.randomUUID(), "passport", passportId, "request_digest", requestDigest,
                "iat", now, "exp", now + 300));
    }

    public void revoke(String passportId) {
        revoked.add(passportId);
    }

    public String revocationList() {
        return sign("kya-revocations+jwt",
                map("iss", issuer, "iat", Instant.now().getEpochSecond(), "revoked", List.copyOf(revoked),
                        "step_up", List.copyOf(stepUp)));
    }

    public String sign(String typ, Map<String, Object> claims) {
        String input = b64(map("alg", "EdDSA", "typ", typ, "kid", thumbprint(issuerKey))) + "." + b64(claims);
        return input + "." + B64URL.encodeToString(ed25519(issuerKey.getPrivate(), input));
    }

    @Override
    public void close() {
        server.stop(0);
    }

    // --- helpers shared with DevTask

    static KeyPair newKeyPair() {
        try {
            return KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    static byte[] ed25519(PrivateKey key, String data) {
        try {
            Signature signature = Signature.getInstance("Ed25519");
            signature.initSign(key);
            signature.update(data.getBytes(StandardCharsets.US_ASCII));
            return signature.sign();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    static String thumbprint(KeyPair key) {
        String canonical = "{\"crv\":\"Ed25519\",\"kty\":\"OKP\",\"x\":\"" + publicX(key) + "\"}";
        return B64URL.encodeToString(sha256(canonical.getBytes(StandardCharsets.US_ASCII)));
    }

    static Map<String, Object> jwk(KeyPair key) {
        return map("kty", "OKP", "crv", "Ed25519", "x", publicX(key), "kid", thumbprint(key));
    }

    public static Map<String, Object> map(Object... keysAndValues) {
        Map<String, Object> result = new LinkedHashMap<>();
        for (int i = 0; i < keysAndValues.length; i += 2) {
            result.put((String) keysAndValues[i], keysAndValues[i + 1]);
        }
        return result;
    }

    public static Map<String, Object> money(int value) {
        return map("value", value, "currency", "TRY");
    }

    private static String publicX(KeyPair key) {
        byte[] spki = key.getPublic().getEncoded();
        return B64URL.encodeToString(Arrays.copyOfRange(spki, spki.length - 32, spki.length));
    }

    private static String b64(Map<String, Object> json) {
        return B64URL.encodeToString(JSON.writeValueAsBytes(json));
    }

    private interface Body {
        String get();
    }

    private void serve(String path, String contentType, Body body) {
        server.createContext(path, exchange -> {
            byte[] bytes = body.get().getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", contentType);
            exchange.sendResponseHeaders(200, bytes.length);
            exchange.getResponseBody().write(bytes);
            exchange.close();
        });
    }
}
