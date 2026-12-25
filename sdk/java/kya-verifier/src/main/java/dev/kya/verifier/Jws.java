package dev.kya.verifier;

import java.security.PublicKey;
import java.util.Base64;
import java.util.function.Function;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** Compact JWS signed with Ed25519, the only algorithm AgentPassport uses. */
record Jws(String type, JsonNode claims) {

    static final JsonMapper JSON = JsonMapper.builder()
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .enable(DeserializationFeature.USE_BIG_DECIMAL_FOR_FLOATS)
            .build();

    /** @param issuerKeys returns the key for a key id, or null if there is none */
    static Jws verify(String compact, Function<String, PublicKey> issuerKeys) {
        String[] parts = compact.split("\\.", -1);
        if (parts.length != 3) {
            throw new IllegalArgumentException("not a compact JWS");
        }
        JsonNode header = json(parts[0]);
        // The algorithm is fixed; trusting the header would allow "none" or an HMAC with the public key.
        if (!"EdDSA".equals(header.path("alg").asString("")) || header.has("crit")) {
            throw new IllegalArgumentException("unsupported JWS header");
        }
        PublicKey key = issuerKeys.apply(header.path("kid").asString(""));
        if (key == null || !Crypto.verify(key, parts[0] + "." + parts[1], Base64.getUrlDecoder().decode(parts[2]))) {
            throw new IllegalArgumentException("not signed by the passport authority");
        }
        return new Jws(header.path("typ").asString(""), json(parts[1]));
    }

    private static JsonNode json(String part) {
        try {
            return JSON.readTree(Base64.getUrlDecoder().decode(part));
        } catch (RuntimeException e) {
            throw new IllegalArgumentException("malformed JWS", e);
        }
    }

    String text(String claim) {
        JsonNode node = claims.path(claim);
        if (!node.isString() || node.asString().isEmpty()) {
            throw new IllegalArgumentException("missing claim " + claim);
        }
        return node.asString();
    }

    long time(String claim) {
        JsonNode node = claims.path(claim);
        if (!node.isIntegralNumber()) {
            throw new IllegalArgumentException("missing claim " + claim);
        }
        return node.asLong();
    }
}
