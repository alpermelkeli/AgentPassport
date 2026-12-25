package dev.kya.devkit;

import static dev.kya.devkit.DevAuthority.map;
import static dev.kya.devkit.DevAuthority.money;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import java.util.function.Function;
import tools.jackson.databind.SerializationFeature;
import tools.jackson.databind.json.JsonMapper;

/**
 * Writes the signed requests that every verifier has to judge the same way. The keys are thrown away afterwards.
 * Usage: VectorGenerator output.json
 */
public final class VectorGenerator {

    private static final String HOST = "shop.example.com";
    private static final String ORDER = "{\"item\":\"usb-c-cable\",\"qty\":2,\"amount\":180}";
    private static final String HUB = "{\"item\":\"usb-c-hub-7\",\"qty\":1,\"amount\":450}";

    private final DevAuthority authority;
    private final long now = Instant.now().getEpochSecond();
    private final List<Map<String, Object>> cases = new ArrayList<>();

    private VectorGenerator(DevAuthority authority) {
        this.authority = authority;
    }

    public static void main(String[] args) throws Exception {
        try (DevAuthority authority = new DevAuthority(0, "https://pa.kya.dev"); DevAuthority forger = new DevAuthority(0, "https://pa.kya.dev")) {
            VectorGenerator generator = new VectorGenerator(authority);
            generator.generate(forger);
            Map<String, Object> file = map("description", "Signed requests and the decision every KYA verifier must reach.",
                    "now", generator.now, "issuer", authority.issuer(), "audience", HOST, "jwks", authority.jwks(),
                    "revocations", authority.revocationList(), "cases", generator.cases);
            Files.writeString(Path.of(args[0]), JsonMapper.builder().enable(SerializationFeature.INDENT_OUTPUT).build().writeValueAsString(file) + "\n");
            System.out.println(generator.cases.size() + " cases written to " + args[0]);
        }
    }

    private void generate(DevAuthority forger) {
        DevTask task = authority.issueTask();

        // Accepted
        add("read products", get(task, "/api/products"), "catalog.read", null, 200, "allowed");
        add("order within limits", order(task, ORDER), "order.create", "180", 200, "allowed");
        add("order exactly at the approval threshold", order(task, ORDER), "order.create", "300", 200, "allowed");
        add("decimal amount", order(task, ORDER), "order.create", "299.99", 200, "allowed");
        add("signed query", get(task.signingQuery(), "/api/products?q=usb-c&page=2"), "catalog.read", null, 200, "allowed");
        add("audience list", order(issue(c -> c.put("aud", List.of("bank.example.com", HOST))), ORDER), "order.create", "180", 200, "allowed");

        // The sender is not proven
        for (String omitted : List.of("@method", "@authority", "@path", "signature-agent", "kya-passport", "content-digest")) {
            add("signature does not cover " + omitted, request("POST", "/api/orders", ORDER,
                    task.sign("POST", HOST, "/api/orders", ORDER, now, omitted)), "order.create", "180", 401, "signature-invalid");
        }
        add("signature too old", request("POST", "/api/orders", ORDER, task.sign("POST", HOST, "/api/orders", ORDER, now - 61, null)),
                "order.create", "180", 401, "signature-expired");
        add("signature from the future", request("POST", "/api/orders", ORDER, task.sign("POST", HOST, "/api/orders", ORDER, now + 61, null)),
                "order.create", "180", 401, "signature-expired");
        add("body changed", with(order(task, ORDER), r -> r.put("body", HUB)), "order.create", "450", 401, "body-mismatch");
        add("digest header removed", header(order(task, ORDER), "content-digest", null), "order.create", "180", 401, "body-mismatch");
        add("path changed", with(order(task, ORDER), r -> r.put("path", "/api/transfer")), "order.create", "180", 401, "signature-invalid");
        add("method changed", with(order(task, ORDER), r -> r.put("method", "PUT")), "order.create", "180", 401, "signature-invalid");
        add("signed query changed", with(get(task.signingQuery(), "/api/products?q=usb-c"), r -> r.put("query", "q=other")),
                "catalog.read", null, 401, "signature-invalid");
        add("sent to another host", with(order(task, ORDER), r -> r.put("authority", "other.example.com")), "order.create", "180", 401, "wrong-host");
        add("stolen passport, other key", order(task.stolenByAttacker(), ORDER), "order.create", "180", 401, "signature-invalid");
        add("forged passport", order(forger.issueTask(this::times), ORDER), "order.create", "180", 401, "passport-invalid");
        add("passport with alg none", header(order(task, ORDER), "kya-passport",
                Base64.getUrlEncoder().withoutPadding().encodeToString("{\"alg\":\"none\"}".getBytes()) + "." + task.passport().split("\\.")[1] + "."),
                "order.create", "180", 401, "passport-invalid");
        add("signature header missing", header(order(task, ORDER), "signature", null), "order.create", "180", 401, "signature-missing");
        add("signature input malformed", header(order(task, ORDER), "signature-input", "sig1=("), "order.create", "180", 401, "signature-invalid");
        add("other signature tag", replaceInput(order(task, ORDER), "tag=\"web-bot-auth\"", "tag=\"other\""), "order.create", "180", 401, "signature-invalid");
        add("nonce changed", replaceInput(order(task, ORDER), "nonce=\"", "nonce=\"x"), "order.create", "180", 401, "signature-invalid");
        add("two matching signatures", with(order(task, ORDER), r -> {
            Map<String, String> h = headers(r);
            h.put("signature-input", h.get("signature-input") + ", sig2" + h.get("signature-input").substring(4));
        }), "order.create", "180", 401, "signature-invalid");
        add("unknown signature agent", header(order(task, ORDER), "signature-agent", "\"https://evil.example\""), "order.create", "180", 401, "signature-invalid");
        add("passport expired", order(issue(c -> c.put("exp", now)), ORDER), "order.create", "180", 401, "passport-expired");
        add("passport not valid yet", order(issue(c -> c.put("nbf", now + 1)), ORDER), "order.create", "180", 401, "passport-expired");
        add("passport for another audience", order(issue(c -> c.put("aud", "bank.example.com")), ORDER), "order.create", "180", 401, "passport-invalid");
        DevTask revoked = issue(c -> { });
        authority.revoke(revoked.passportId());
        add("passport revoked", order(revoked, ORDER), "order.create", "180", 401, "passport-revoked");

        // Outside the visa
        add("host not in visa", order(issue(c -> visa(c).put("hosts", List.of("other.example.com"))), ORDER), "order.create", "180", 403, "host-not-allowed");
        add("action not in visa", order(task, ORDER), "funds.transfer", "9000", 403, "action-not-allowed");
        add("amount missing", order(task, ORDER), "order.create", null, 403, "amount-unknown");
        add("negative amount", order(task, ORDER), "order.create", "-1", 403, "amount-invalid");
        add("absurd exponent", order(task, ORDER), "order.create", "1e999999999", 403, "amount-invalid");
        add("other currency", order(issue(c -> visa(c).put("actions", List.of(map("name", "order.create",
                "per_request", map("value", 500, "currency", "EUR"))))), ORDER), "order.create", "180", 403, "currency-mismatch");

        // Approvals
        add("above the approval threshold", order(task, HUB), "order.create", "450", 403, "approval-required");
        add("just above the approval threshold", order(task, HUB), "order.create", "300.01", 403, "approval-required");
        add("above the per-request limit", order(task, HUB), "order.create", "501", 403, "approval-required");
        DevTask watched = issue(c -> { });
        authority.requireStepUp(watched.passportId());
        add("low trust, change", order(watched, ORDER), "order.create", "180", 403, "approval-required");
        add("low trust, read", get(watched, "/api/products"), "catalog.read", null, 200, "allowed");
        String digest = digest("POST", "/api/orders", HUB);
        add("approved", header(order(task, HUB), "kya-approval", authority.approve(task.passportId(), digest)), "order.create", "450", 200, "allowed");
        add("approval for another request", header(order(task, ORDER), "kya-approval", authority.approve(task.passportId(), digest)),
                "order.create", "450", 403, "approval-invalid");
        add("approval for another passport", header(order(task, HUB), "kya-approval", authority.approve("pp_other", digest)),
                "order.create", "450", 403, "approval-invalid");
        add("forged approval", header(order(task, HUB), "kya-approval", forger.approve(task.passportId(), digest)),
                "order.create", "450", 403, "approval-invalid");
        add("passport used as approval", header(order(task, HUB), "kya-approval", task.passport()), "order.create", "450", 403, "approval-invalid");
        add("approval does not widen the visa", header(order(task, HUB), "kya-approval", authority.approve(task.passportId(), digest)),
                "funds.transfer", "450", 403, "action-not-allowed");

        // Delegation
        DevTask child = child(task, c -> visa(c).put("actions", List.of(map("name", "catalog.read"))));
        add("sub-task with fewer rights", parents(get(child, "/api/products"), task), "catalog.read", null, 200, "allowed");
        DevTask grandchild = child(child, c -> visa(c).put("actions", List.of(map("name", "catalog.read"))));
        add("two levels", parents(get(grandchild, "/api/products"), child, task), "catalog.read", null, 200, "allowed");
        add("sub-task uses a right only its parent has", parents(order(child, ORDER), task), "order.create", "180", 403, "action-not-allowed");
        add("parent missing", get(child, "/api/products"), "catalog.read", null, 401, "delegation-invalid");
        add("chain stops before the root", parents(get(grandchild, "/api/products"), child), "catalog.read", null, 401, "delegation-invalid");
        add("wrong parent", parents(get(child, "/api/products"), authority.issueTask(this::times)), "catalog.read", null, 401, "delegation-invalid");
        add("sub-task with an extra action", parents(order(child(task, c -> visa(c).put("actions",
                List.of(map("name", "funds.transfer")))), ORDER), task), "funds.transfer", "180", 403, "delegation-invalid");
        add("sub-task with a higher limit", parents(order(child(task, c -> visa(c).put("actions", List.of(map("name", "order.create",
                "per_request", money(5000), "total", money(1000), "approval_above", money(300))))), ORDER), task),
                "order.create", "180", 403, "delegation-invalid");
        add("sub-task without its parent's limit", parents(order(child(task, c -> visa(c).put("actions",
                List.of(map("name", "order.create")))), ORDER), task), "order.create", "180", 403, "delegation-invalid");
        add("sub-task with an extra host", parents(order(child(task, c -> visa(c).put("hosts",
                List.of(HOST, "evil.example"))), ORDER), task), "order.create", "180", 403, "delegation-invalid");
        add("sub-task outlives its parent", parents(order(child(task, c -> c.put("exp", now + 9000)), ORDER), task), "order.create", "180", 403, "delegation-invalid");
        add("sub-task of a revoked parent", parents(order(child(revoked, c -> { }), ORDER), revoked), "order.create", "180", 401, "passport-revoked");
    }

    // --- building blocks

    private void times(Map<String, Object> claims) {
        claims.put("iat", now);
        claims.put("nbf", now);
        claims.put("exp", now + 7200);
    }

    private DevTask issue(Consumer<Map<String, Object>> change) {
        return authority.issueTask(claims -> {
            times(claims);
            change.accept(claims);
        });
    }

    @SuppressWarnings("unchecked")
    private DevTask child(DevTask parent, Consumer<Map<String, Object>> change) {
        return issue(claims -> {
            ((Map<String, Object>) claims.get("kya")).put("parent", parent.passportId());
            change.accept(claims);
        });
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> visa(Map<String, Object> claims) {
        return (Map<String, Object>) ((Map<String, Object>) claims.get("kya")).get("visa");
    }

    private Map<String, Object> get(DevTask task, String path) {
        return request("GET", path, null, task.sign("GET", HOST, path, null, now, null));
    }

    private Map<String, Object> order(DevTask task, String body) {
        return request("POST", "/api/orders", body, task.sign("POST", HOST, "/api/orders", body, now, null));
    }

    private static Map<String, Object> request(String method, String path, String body, Map<String, String> signed) {
        Map<String, Object> headers = map();
        signed.forEach((name, value) -> headers.put(name.toLowerCase(), value));
        int query = path.indexOf('?');
        return map("method", method, "authority", HOST, "path", query < 0 ? path : path.substring(0, query),
                "query", query < 0 ? null : path.substring(query + 1), "headers", headers, "body", body == null ? "" : body);
    }

    private static Map<String, Object> with(Map<String, Object> request, Consumer<Map<String, Object>> change) {
        change.accept(request);
        return request;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, String> headers(Map<String, Object> request) {
        return (Map<String, String>) request.get("headers");
    }

    private static Map<String, Object> header(Map<String, Object> request, String name, String value) {
        if (value == null) {
            headers(request).remove(name);
        } else {
            headers(request).put(name, value);
        }
        return request;
    }

    private static Map<String, Object> replaceInput(Map<String, Object> request, String from, String to) {
        return header(request, "signature-input", headers(request).get("signature-input").replace(from, to));
    }

    private static Map<String, Object> parents(Map<String, Object> request, DevTask... parents) {
        return header(request, "kya-parent-passports", String.join(", ", java.util.Arrays.stream(parents).map(DevTask::passport).toList()));
    }

    /** Written independently of the verifier, like the signatures. */
    static String digest(String method, String pathAndQuery, String body) {
        return digest(method, HOST, pathAndQuery, body);
    }

    static String digest(String method, String authority, String pathAndQuery, String body) {
        Function<String, String> hash = text -> Base64.getEncoder()
                .encodeToString(DevAuthority.sha256(text.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        return "sha-256=:" + hash.apply("kya-request-v1\n" + method + "\n" + authority + "\n" + pathAndQuery + "\n" + hash.apply(body)) + ":";
    }

    private void add(String name, Map<String, Object> request, String action, String amount, int status, String code) {
        Object query = request.get("query");
        cases.add(map("name", name, "request", request,
                "request_digest", digest((String) request.get("method"), (String) request.get("authority"),
                        request.get("path") + (query == null ? "" : "?" + query), (String) request.get("body")),
                "action", action, "amount", amount, "currency", "TRY", "expect", map("status", status, "code", code)));
    }
}
