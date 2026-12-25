package dev.kya.console;

import dev.kya.verifier.SignedRequest;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;
import tools.jackson.databind.JsonNode;

/**
 * Step-up approvals. They live a few minutes, so they are kept in memory: after a restart the agent simply asks again.
 */
@Service
class Approvals {

    enum Status { PENDING, APPROVED, REJECTED, EXPIRED }

    /** The request exactly as the service refused it. */
    record Refused(String passport, String method, String host, String target, byte[] body, String reason,
                   String requestDigest, String justification) { }

    record Approval(String id, Refused request, JsonNode principal, String task, Instant created, Instant expires,
                    Status status, String note, String grant, Instant grantExpires) {

        Approval decided(Status status, String note, String grant, Instant grantExpires) {
            return new Approval(id, request, principal, task, created, expires, status, note, grant, grantExpires);
        }
    }

    static final Duration TIME_TO_DECIDE = Duration.ofMinutes(10);
    static final Duration GRANT_LIFETIME = Duration.ofMinutes(5);
    static final int MAX_BODY = 64 * 1024;
    /** An agent that keeps asking could tire its principal into approving. */
    static final int MAX_PENDING = 5;
    private static final Duration KEEP = Duration.ofHours(1);
    private static final String ID_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";

    private final Platform platform;
    private final SecureRandom random = new SecureRandom();
    /** Oldest first. */
    private final Map<String, Approval> approvals = new LinkedHashMap<>();
    Clock clock = Clock.systemUTC();

    Approvals(Platform platform) {
        this.platform = platform;
    }

    /** Opens an approval, or returns the pending one if the agent repeats the same request. */
    synchronized Approval open(Refused r) {
        if (r.body().length > MAX_BODY) {
            throw new ResponseStatusException(HttpStatus.CONTENT_TOO_LARGE, "the request is too large to be shown for approval");
        }
        // The person decides about what we display, and the grant covers the digest. So we never trust that the two
        // belong together, but calculate the digest from what we display.
        int query = r.target().indexOf('?');
        String digest = new SignedRequest(r.method(), r.host(), query < 0 ? r.target() : r.target().substring(0, query),
                query < 0 ? null : r.target().substring(query + 1), Map.of(), r.body()).digest();
        if (!digest.equals(r.requestDigest())) {
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_CONTENT, "the digest does not belong to this request");
        }
        JsonNode passport = platform.passport(r.passport());
        if (passport == null || !passport.path("status").asString("").equals("active")) {
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_CONTENT, "no active passport with this id");
        }
        refresh();
        List<Approval> pending = approvals.values().stream()
                .filter(a -> a.status() == Status.PENDING && a.request().passport().equals(r.passport())).toList();
        for (Approval a : pending) {
            if (a.request().requestDigest().equals(digest)) {
                return a;
            }
        }
        if (pending.size() >= MAX_PENDING) {
            throw new ResponseStatusException(HttpStatus.TOO_MANY_REQUESTS, "this agent already waits for " + MAX_PENDING + " approvals");
        }
        // The principal comes from the authority, not from the caller.
        JsonNode kya = passport.path("claims").path("kya");
        Instant now = clock.instant().truncatedTo(ChronoUnit.SECONDS);
        Approval approval = new Approval(newId(), r, kya.path("principal"), kya.path("task").path("name").asString(""), now,
                now.plus(TIME_TO_DECIDE), Status.PENDING, null, null, null);
        platform.record("approval.requested", r.passport(), Map.of("approval", approval.id(), "host", r.host(), "reason", r.reason()));
        approvals.put(approval.id(), approval);
        return approval;
    }

    synchronized List<Approval> of(Person person) {
        refresh();
        return approvals.values().stream().filter(a -> person.is(a.principal())).toList().reversed();
    }

    /** Only the principal can decide; for anyone else the approval does not exist. */
    synchronized Approval decide(Person person, String id, boolean approve, String note) {
        refresh();
        Approval approval = approvals.get(id);
        if (approval == null || !person.is(approval.principal())) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        }
        if (approval.status() != Status.PENDING) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "already " + approval.status().name().toLowerCase());
        }
        String cleanNote = note == null || note.isBlank() ? null : note.strip().substring(0, Math.min(note.strip().length(), 500));
        String passport = approval.request().passport();
        Approval decided = approve
                ? approval.decided(Status.APPROVED, cleanNote, platform.grant(id, passport, approval.request().requestDigest()),
                        clock.instant().plus(GRANT_LIFETIME))
                : approval.decided(Status.REJECTED, cleanNote, null, null);
        approvals.put(id, decided);
        platform.record(approve ? "approval.granted" : "approval.rejected", passport, Map.of("approval", id, "by", person.sub()));
        return decided;
    }

    /** For the runner: an agent can only follow its own approvals. */
    synchronized Approval find(String id, String passport) {
        refresh();
        Approval approval = approvals.get(id);
        if (approval == null || !approval.request().passport().equals(passport)) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        }
        return approval;
    }

    /** For the signing proxy: the grant for exactly this request, if there is one. */
    synchronized String grant(String passport, String requestDigest) {
        refresh();
        return approvals.values().stream()
                .filter(a -> a.grant() != null && a.grantExpires().isAfter(clock.instant()) && a.request().passport().equals(passport)
                        && a.request().requestDigest().equals(requestDigest))
                .max(Comparator.comparing(Approval::created)).map(Approval::grant)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
    }

    private void refresh() {
        Instant now = clock.instant();
        approvals.values().removeIf(a -> a.created().plus(KEEP).isBefore(now));
        approvals.replaceAll((id, a) -> a.status() == Status.PENDING && !a.expires().isAfter(now)
                ? a.decided(Status.EXPIRED, null, null, null) : a);
    }

    private String newId() {
        StringBuilder id = new StringBuilder("ap_");
        for (int i = 0; i < 12; i++) {
            id.append(ID_ALPHABET.charAt(random.nextInt(ID_ALPHABET.length())));
        }
        return id.toString();
    }
}
