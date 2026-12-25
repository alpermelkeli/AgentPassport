package dev.kya.verifier;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.HexFormat;
import tools.jackson.databind.JsonNode;

final class Crypto {

    /** DER header of an Ed25519 public key; the 32 raw key bytes follow it. */
    private static final byte[] SPKI_PREFIX = HexFormat.of().parseHex("302a300506032b6570032100");

    private Crypto() { }

    /** An Ed25519 public key with its RFC 7638 thumbprint. */
    record TaskKey(PublicKey key, String thumbprint) { }

    static TaskKey ed25519Key(JsonNode jwk) {
        if (!"OKP".equals(jwk.path("kty").asString("")) || !"Ed25519".equals(jwk.path("crv").asString(""))) {
            throw new IllegalArgumentException("not an Ed25519 key");
        }
        String x = jwk.path("x").asString("");
        byte[] raw = Base64.getUrlDecoder().decode(x);
        // Re-encoding rejects alternative spellings of the same key, which would change the thumbprint.
        if (raw.length != 32 || !base64Url(raw).equals(x)) {
            throw new IllegalArgumentException("malformed Ed25519 key");
        }
        byte[] spki = new byte[SPKI_PREFIX.length + 32];
        System.arraycopy(SPKI_PREFIX, 0, spki, 0, SPKI_PREFIX.length);
        System.arraycopy(raw, 0, spki, SPKI_PREFIX.length, 32);
        try {
            PublicKey key = KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(spki));
            String canonical = "{\"crv\":\"Ed25519\",\"kty\":\"OKP\",\"x\":\"" + x + "\"}";
            return new TaskKey(key, base64Url(sha256(canonical.getBytes(StandardCharsets.US_ASCII))));
        } catch (GeneralSecurityException e) {
            throw new IllegalArgumentException("malformed Ed25519 key", e);
        }
    }

    static boolean verify(PublicKey key, String data, byte[] signature) {
        try {
            Signature verifier = Signature.getInstance("Ed25519");
            verifier.initVerify(key);
            verifier.update(data.getBytes(StandardCharsets.US_ASCII));
            return verifier.verify(signature);
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    static String base64(byte[] data) {
        return Base64.getEncoder().encodeToString(data);
    }

    static String base64Url(byte[] data) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(data);
    }
}
