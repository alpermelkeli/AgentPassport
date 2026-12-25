package dev.kya.verifier;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.PublicKey;
import java.time.Clock;
import java.time.Duration;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import tools.jackson.databind.JsonNode;

/**
 * Keeps local copies of the passport authority's public keys and revocation list,
 * so that verifying a request normally needs no network call.
 */
public final class AuthorityClient implements AutoCloseable {

    private static final Logger log = LoggerFactory.getLogger(AuthorityClient.class);
    /** Limits how often requests with made-up key ids, or an outage, can make us call the authority. */
    private static final Duration MIN_RETRY = Duration.ofSeconds(1);

    /** Where keys and lists come from; the default is HTTP. */
    interface Source {
        String get(String path) throws Exception;
    }

    /** @param stepUp passports whose trust score is low enough that every change needs approval */
    private record Revocations(long issuedAt, Set<String> ids, Set<String> stepUp) { }

    private final String issuer;
    private final Duration maxAge;
    private final Clock clock;
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2)).build();
    private final Source source;
    private final ScheduledExecutorService poller = Executors.newSingleThreadScheduledExecutor(
            Thread.ofPlatform().daemon().name("kya-revocations").factory());

    private volatile Map<String, PublicKey> keys = Map.of();
    private volatile Revocations revocations = new Revocations(0, Set.of(), Set.of());
    private long lastKeyFetch;
    private long lastRevocationFetch;

    public AuthorityClient(String issuer, Duration refresh, Duration maxAge, Clock clock) {
        this(issuer, refresh, maxAge, clock, null);
    }

    AuthorityClient(String issuer, Duration refresh, Duration maxAge, Clock clock, Source source) {
        this.source = source == null ? this::get : source;
        this.issuer = issuer;
        this.maxAge = maxAge;
        this.clock = clock;
        lastKeyFetch = lastRevocationFetch = System.nanoTime() - MIN_RETRY.toNanos();
        poller.scheduleWithFixedDelay(this::refreshRevocations, 0, refresh.toMillis(), TimeUnit.MILLISECONDS);
    }

    String issuer() {
        return issuer;
    }

    PublicKey key(String keyId) {
        PublicKey key = keys.get(keyId);
        if (key == null) {
            refreshKeys(keyId);
            key = keys.get(keyId);
        }
        if (key == null && keys.isEmpty()) {
            throw KyaRejectedException.unavailable("authority-unavailable", "the passport authority's keys are not available");
        }
        return key;
    }

    /** Fails closed: without a recent list we cannot know that a passport is still good. */
    boolean isRevoked(String passportId) {
        if (isStale()) {
            refreshRevocations();
            if (isStale()) {
                throw KyaRejectedException.unavailable("revocation-list-stale", "no recent revocation list is available");
            }
        }
        return revocations.ids().contains(passportId);
    }

    /** Call after {@link #isRevoked}, which makes sure the list is recent. */
    boolean needsStepUp(String passportId) {
        return revocations.stepUp().contains(passportId);
    }

    private boolean isStale() {
        return clock.instant().getEpochSecond() - revocations.issuedAt() > maxAge.toSeconds();
    }

    private synchronized void refreshKeys(String wanted) {
        if (keys.containsKey(wanted) || System.nanoTime() - lastKeyFetch < MIN_RETRY.toNanos()) {
            return;
        }
        lastKeyFetch = System.nanoTime();
        try {
            Map<String, PublicKey> fresh = new HashMap<>();
            for (JsonNode jwk : Jws.JSON.readTree(source.get("/.well-known/jwks.json")).path("keys")) {
                if ("Ed25519".equals(jwk.path("crv").asString(""))) {
                    fresh.put(jwk.path("kid").asString(""), Crypto.ed25519Key(jwk).key());
                }
            }
            keys = Map.copyOf(fresh);
        } catch (Exception e) {
            log.warn("could not fetch the passport authority's keys: {}", e.toString());
        }
    }

    private void refreshRevocations() {
        synchronized (poller) {
            if (System.nanoTime() - lastRevocationFetch < MIN_RETRY.toNanos()) {
                return;
            }
            lastRevocationFetch = System.nanoTime();
            try {
                Jws jws = Jws.verify(source.get("/v1/revocations"), this::key);
                long issuedAt = jws.time("iat");
                if (!"kya-revocations+jwt".equals(jws.type()) || !issuer.equals(jws.text("iss"))
                        || !jws.claims().path("revoked").isArray()) {
                    throw new IllegalArgumentException("not a revocation list");
                }
                if (issuedAt > clock.instant().getEpochSecond() + 60 || issuedAt < revocations.issuedAt()) {
                    throw new IllegalArgumentException("revocation list is from the future or older than the current one");
                }
                revocations = new Revocations(issuedAt, ids(jws.claims().path("revoked")), ids(jws.claims().path("step_up")));
            } catch (Exception e) {
                log.warn("could not refresh the revocation list: {}", e.toString());
            }
        }
    }

    private static Set<String> ids(JsonNode array) {
        Set<String> ids = new HashSet<>();
        array.forEach(id -> ids.add(id.asString("")));
        return Set.copyOf(ids);
    }

    private String get(String path) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(issuer + path)).timeout(Duration.ofSeconds(3)).build();
        HttpResponse<String> response = http.send(request, HttpResponse.BodyHandlers.ofString());
        if (response.statusCode() != 200) {
            throw new IllegalStateException(path + " returned " + response.statusCode());
        }
        return response.body();
    }

    @Override
    public void close() {
        poller.shutdownNow();
        http.shutdownNow();
    }
}
