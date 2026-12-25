package dev.kya.verifier;

import java.util.Map;

/**
 * What the verifier needs to know about an HTTP request.
 *
 * @param authority lower-case host, without the scheme's default port
 * @param path raw (still encoded) path
 * @param query raw query without the question mark, or null
 * @param headers lower-case names; repeated headers joined with ", "
 */
public record SignedRequest(String method, String authority, String path, String query,
                            Map<String, String> headers, byte[] body) {

    String header(String name) {
        return headers.get(name);
    }

    /**
     * What a principal approves: method, host, path, query and body of one exact request.
     * The design document leaves this format open; the signing proxy and the authority must use the same one.
     */
    public String digest() {
        String canonical = String.join("\n", "kya-request-v1", method, authority,
                query == null ? path : path + "?" + query, Crypto.base64(Crypto.sha256(body)));
        return "sha-256=:" + Crypto.base64(Crypto.sha256(canonical.getBytes(java.nio.charset.StandardCharsets.UTF_8))) + ":";
    }
}
