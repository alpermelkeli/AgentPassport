package dev.kya.devkit;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Development stand-in for the signing proxy: holds one task's key and signs its requests.
 * It builds the signature base on its own, without using verifier code, so tests compare two implementations.
 */
public final class DevTask {

    private final String issuer;
    private final String passportId;
    private final KeyPair key;
    private final String passport;
    private boolean signQuery;

    DevTask(String issuer, String passportId, KeyPair key, String passport) {
        this.issuer = issuer;
        this.passportId = passportId;
        this.key = key;
        this.passport = passport;
    }

    public String passportId() {
        return passportId;
    }

    public String passport() {
        return passport;
    }

    /** Also covers the query string, which the v0.3 profile leaves out. */
    public DevTask signingQuery() {
        DevTask task = new DevTask(issuer, passportId, key, passport);
        task.signQuery = true;
        return task;
    }

    /** The same key with another passport, for example one the agent edited. */
    DevTask withPassport(String other) {
        return new DevTask(issuer, passportId, key, other);
    }

    /** The same passport in the hands of someone who does not have the task key. */
    public DevTask stolenByAttacker() {
        return new DevTask(issuer, passportId, DevAuthority.newKeyPair(), passport);
    }

    public Map<String, String> sign(String method, String authority, String path, String body) {
        return sign(method, authority, path, body, Instant.now().getEpochSecond(), null);
    }

    /** @param omit a component to leave out of the signature, or null for a complete one */
    public Map<String, String> sign(String method, String authority, String path, String body, long created, String omit) {
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("Signature-Agent", "\"" + issuer + "\"");
        headers.put("KYA-Passport", passport);
        if (body != null) {
            headers.put("Content-Digest", "sha-256=:" + Base64.getEncoder()
                    .encodeToString(DevAuthority.sha256(body.getBytes(StandardCharsets.UTF_8))) + ":");
        }

        Map<String, String> values = new LinkedHashMap<>();
        values.put("@method", method);
        values.put("@authority", authority);
        values.put("@path", path.contains("?") ? path.substring(0, path.indexOf('?')) : path);
        if (signQuery && path.contains("?")) {
            values.put("@query", path.substring(path.indexOf('?')));
        }
        headers.forEach((name, value) -> values.put(name.toLowerCase(), value));
        values.remove(omit);

        List<String> names = new ArrayList<>();
        StringBuilder base = new StringBuilder();
        values.forEach((name, value) -> {
            names.add("\"" + name + "\"");
            base.append('"').append(name).append("\": ").append(value).append('\n');
        });
        String params = "(" + String.join(" ", names) + ");created=" + created + ";expires=" + (created + 60)
                + ";keyid=\"" + DevAuthority.thumbprint(key) + "\";nonce=\"" + UUID.randomUUID() + "\";tag=\"web-bot-auth\"";
        base.append("\"@signature-params\": ").append(params);

        headers.put("Signature-Input", "sig1=" + params);
        headers.put("Signature", "sig1=:" + Base64.getEncoder()
                .encodeToString(DevAuthority.ed25519(key.getPrivate(), base.toString())) + ":");
        return headers;
    }
}
