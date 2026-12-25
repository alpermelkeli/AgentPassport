package dev.kya.verifier;

import static dev.kya.verifier.KyaRejectedException.forbidden;
import static dev.kya.verifier.KyaRejectedException.unauthenticated;

import dev.kya.verifier.StructuredFields.Item;
import java.security.MessageDigest;
import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import tools.jackson.databind.JsonNode;

/**
 * Answers "who sent this, and is their passport good here?". The steps follow the design document's
 * signature verification checklist, items 1 to 6, the host part of 7, and 8.
 */
public final class RequestVerifier {

    /**
     * A request whose sender is proven. What it may do is decided by {@link ActionAuthorizer}.
     *
     * @param changesState false for GET and HEAD, which never need step-up because of a low trust score
     */
    public record Verified(Passport passport, String requestDigest, String approval, boolean changesState) { }

    static final String ANY_RELYING_PARTY = "kya:relying-parties";
    private static final long CLOCK_WINDOW = 60;
    private static final long NONCE_MEMORY = 300;
    private static final int MAX_PARENTS = 5;

    private final AuthorityClient authority;
    private final String audience;
    private final boolean requireSignedQuery;
    private final Clock clock;
    private final Map<String, Long> nonces = new ConcurrentHashMap<>();
    private final AtomicLong nextCleanup = new AtomicLong();

    /** @param audience this service's public host, with the port if it is not the default one */
    public RequestVerifier(AuthorityClient authority, String audience, boolean requireSignedQuery, Clock clock) {
        this.authority = authority;
        this.audience = audience;
        this.requireSignedQuery = requireSignedQuery;
        this.clock = clock;
    }

    public Verified verify(SignedRequest request) {
        long now = clock.instant().getEpochSecond();

        // 1. A complete signature. Without the authority check, a request signed for another shop would work here.
        HttpSignature signature = parseSignature(request);
        if (!audience.equals(request.authority())) {
            throw unauthenticated("wrong-host", "the request was sent for " + request.authority());
        }

        // 2. Fresh, and not seen before.
        long created;
        String keyId;
        String nonceKey;
        try {
            created = signature.time("created");
            keyId = signature.text("keyid");
            nonceKey = keyId + " " + signature.text("nonce");
            if (Math.abs(now - created) > CLOCK_WINDOW || signature.time("expires") <= now) {
                throw unauthenticated("signature-expired", "the signature is not fresh");
            }
        } catch (IllegalArgumentException e) {
            throw unauthenticated("signature-invalid", e.getMessage());
        }
        if (nonces.containsKey(nonceKey)) {
            throw replayed();
        }

        // 3. The body is the one that was signed.
        checkBody(request);

        // 4. A passport from our authority, valid now and meant for us.
        Passport passport = readPassport(request.header("kya-passport"), now);

        // 5. Not revoked.
        if (authority.isRevoked(passport.id())) {
            throw unauthenticated("passport-revoked", "the passport was revoked");
        }

        // 6. Signed with the key the passport names.
        String base;
        try {
            base = signature.base(request);
        } catch (IllegalArgumentException e) {
            throw unauthenticated("signature-invalid", e.getMessage());
        }
        if (!keyId.equals(passport.taskKey().thumbprint())
                || !Crypto.verify(passport.taskKey().key(), base, signature.value())) {
            throw unauthenticated("signature-invalid", "the signature does not match the passport's task key");
        }
        // Remembered only now, so that unsigned junk can neither fill the memory nor burn someone else's nonce.
        if (nonces.putIfAbsent(nonceKey, now + NONCE_MEMORY) != null) {
            throw replayed();
        }
        forgetOldNonces(now);

        // 7. (host) The visa covers this service.
        if (!passport.hosts().contains(audience)) {
            throw forbidden("host-not-allowed", "the visa does not include " + audience);
        }
        // 8. No sub-task has more rights than its parent.
        checkParents(passport, request.header("kya-parent-passports"), now);
        return new Verified(passport, request.digest(), request.header("kya-approval"),
                !request.method().equals("GET") && !request.method().equals("HEAD"));
    }

    /**
     * The parents travel with the request, nearest first, so no network call is needed. The header does not have to
     * be signed by the task: each parent is signed by the authority and named by its child.
     */
    private void checkParents(Passport passport, String header, long now) {
        List<String> parents = header == null || passport.parent() == null ? List.of() : List.of(header.split(", *"));
        if (parents.size() > MAX_PARENTS) {
            throw unauthenticated("delegation-invalid", "the delegation chain is too long");
        }
        Passport child = passport;
        for (String compact : parents) {
            Passport parent = readPassport(compact, now);
            if (!parent.id().equals(child.parent())) {
                throw unauthenticated("delegation-invalid", "the delegation chain is broken");
            }
            if (authority.isRevoked(parent.id())) {
                throw unauthenticated("passport-revoked", "a parent passport was revoked");
            }
            if (!child.isAttenuationOf(parent)) {
                throw forbidden("delegation-invalid", "a sub-task has more rights than its parent");
            }
            child = parent;
        }
        if (child.parent() != null) {
            throw unauthenticated("delegation-invalid", "the delegation chain does not reach a root passport");
        }
    }

    private HttpSignature parseSignature(SignedRequest request) {
        for (String header : List.of("signature-input", "signature", "signature-agent", "kya-passport")) {
            if (request.header(header) == null) {
                throw unauthenticated("signature-missing", "missing header " + header);
            }
        }
        try {
            HttpSignature signature = HttpSignature.parse(request.header("signature-input"), request.header("signature"),
                    params -> "web-bot-auth".equals(params.get("tag")));
            List<String> required = new ArrayList<>(
                    List.of("@method", "@authority", "@path", "signature-agent", "kya-passport"));
            if (request.body().length > 0) {
                required.add("content-digest");
            }
            if (requireSignedQuery && request.query() != null) {
                required.add("@query");
            }
            required.removeAll(signature.components());
            if (!required.isEmpty()) {
                throw new IllegalArgumentException("the signature does not cover " + required);
            }
            if (!authority.issuer().equals(StructuredFields.parseItem(request.header("signature-agent")).value())) {
                throw new IllegalArgumentException("unknown signature agent");
            }
            return signature;
        } catch (IllegalArgumentException e) {
            throw unauthenticated("signature-invalid", e.getMessage());
        }
    }

    private static void checkBody(SignedRequest request) {
        String header = request.header("content-digest");
        if (header == null && request.body().length == 0) {
            return;
        }
        try {
            Item digest = header == null ? null : StructuredFields.parseDictionary(header).get("sha-256");
            if (digest != null && digest.value() instanceof byte[] expected
                    && MessageDigest.isEqual(expected, Crypto.sha256(request.body()))) {
                return;
            }
        } catch (IllegalArgumentException e) {
            // Same answer as a wrong digest.
        }
        throw unauthenticated("body-mismatch", "the body does not match its Content-Digest");
    }

    private Passport readPassport(String compact, long now) {
        try {
            Jws jws = Jws.verify(compact, authority::key);
            if (!authority.issuer().equals(jws.text("iss")) || !audienceMatches(jws.claims().path("aud"), audience)) {
                throw new IllegalArgumentException("wrong issuer or audience");
            }
            if (now < jws.time("nbf") || now >= jws.time("exp")) {
                throw unauthenticated("passport-expired", "the passport is not valid at this time");
            }
            return Passport.from(jws);
        } catch (IllegalArgumentException e) {
            throw unauthenticated("passport-invalid", e.getMessage());
        }
    }

    static boolean audienceMatches(JsonNode aud, String audience) {
        if (aud.isArray()) {
            for (JsonNode entry : aud) {
                if (audienceMatches(entry, audience)) {
                    return true;
                }
            }
            return false;
        }
        String value = aud.asString("");
        return value.equals(ANY_RELYING_PARTY) || value.equals(audience);
    }

    private static KyaRejectedException replayed() {
        return unauthenticated("replayed", "this signed request was already used");
    }

    private void forgetOldNonces(long now) {
        long due = nextCleanup.get();
        if (now >= due && nextCleanup.compareAndSet(due, now + 30)) {
            nonces.values().removeIf(expiry -> expiry < now);
        }
    }
}
