package dev.kya.devkit;

import static dev.kya.devkit.DevAuthority.map;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import tools.jackson.databind.JsonNode;

/**
 * Development stand-in for everything the console reads: passport authority, ledger, trust observer and policies.
 * Its trust score uses only the design document's fixed penalties, not the anomaly model.
 */
public final class DevPlatform implements AutoCloseable {

    static final class Task {
        DevTask signer;
        Map<String, Object> claims;
        String credential;
        String status = "active";
        double score = 0.8;
        final List<Double> scores = new ArrayList<>(List.of(0.8));
    }

    private final DevAuthority authority;
    private final DevLogin login;
    private final String serviceToken;
    private final Map<String, Task> tasks = new LinkedHashMap<>();
    private final List<Map<String, Object>> ledger = new ArrayList<>();
    private String lastHash = "0".repeat(64);
    private int nextTask = 1;

    public DevPlatform(int port, String serviceToken, String consoleUrl) throws IOException {
        this.serviceToken = serviceToken;
        authority = new DevAuthority(port);
        HttpServer server = authority.server();
        login = new DevLogin(server, authority.issuer() + "/idp", consoleUrl + "/login/oauth2/code/sso");
        route("/v1/passports", this::passports);
        route("/v1/approvals", this::approvals);
        route("/v1/ledger/entries", this::entries);
        route("/v1/ledger/checkpoint", (e, body) -> checkpoint());
        route("/v1/ledger/events", (e, body) -> {
            event(body);
            return Map.of();
        });
        route("/v1/policies", (e, body) -> List.of(POLICY));
        route("/v1/gateways", (e, body) -> List.of(map("name", "kya-egress-only", "egress", List.of("kya-proxy:3128"), "ready", true)));
        route("/dev/tasks", this::launch);
    }

    public String url() {
        return authority.issuer();
    }

    public DevAuthority authority() {
        return authority;
    }

    // --- tasks (in the real system: the admission proxy, AX and the passport authority)

    /** @param shape changes the default shopping claims, or null */
    public synchronized Task launch(String principal, java.util.function.Consumer<Map<String, Object>> shape) {
        Task task = new Task();
        String name = "shop-%04d".formatted(nextTask++);
        task.signer = authority.issueTask(claims -> {
            claims.put("sub", "spiffe://kya.dev/ns/default/task/" + name);
            Map<String, Object> kya = child(claims, "kya");
            child(kya, "task").put("name", name);
            child(kya, "task").put("model", "anthropic/claude-opus-5");
            child(kya, "principal").put("sub", principal);
            child(kya, "principal").put("idp", login.issuer());
            List<Object> actions = new ArrayList<>((List<?>) child(kya, "visa").get("actions"));
            actions.add(map("name", "payments.read"));
            actions.add(map("name", "payments.pay", "per_request", DevAuthority.money(200), "total", DevAuthority.money(400)));
            child(kya, "visa").put("actions", actions);
            child(kya, "visa").put("hosts", List.of("shop.example.com", "pay.example.com"));
            if (shape != null) {
                shape.accept(claims);
            }
            task.claims = claims;
        }).signingQuery();
        task.credential = DevLogin.random();
        tasks.put(task.signer.passportId(), task);
        append("task.created", task, map("gateway", "kya-egress-only"));
        append("passport.issued", task, map("expires", task.claims.get("exp")));
        return task;
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> child(Map<String, Object> parent, String key) {
        return (Map<String, Object>) parent.get(key);
    }

    public static String passportId(Task task) {
        return task.signer.passportId();
    }

    synchronized Task byCredential(String credential) {
        return tasks.values().stream().filter(t -> MessageDigest.isEqual(bytes(t.credential), bytes(credential))).findAny().orElse(null);
    }

    private Object launch(HttpExchange exchange, JsonNode body) {
        Task task = launch(body.path("principal").asString("alper@cs.example.edu"), null);
        return map("task", child(child(task.claims, "kya"), "task").get("name"), "passport", passportId(task),
                "http_proxy", "http://task:" + task.credential + "@127.0.0.1:3128");
    }

    private synchronized Object passports(HttpExchange exchange, JsonNode body) {
        String path = exchange.getRequestURI().getPath();
        if (exchange.getRequestMethod().equals("POST")) {
            Task task = tasks.get(path.replaceAll(".*/|:revoke$", ""));
            if (task == null || !path.endsWith(":revoke")) {
                return null;
            }
            revoke(task, "revoked", body.path("by").asString("unknown"));
            return Map.of();
        }
        return tasks.values().stream().map(t -> map("claims", t.claims, "status", t.status, "score", hundredths(t.score),
                "scores", t.scores.stream().map(DevPlatform::hundredths).toList())).toList();
    }

    private void revoke(Task task, String status, String by) {
        if (!task.status.equals("active")) {
            return;
        }
        task.status = status;
        authority.revoke(passportId(task));
        append("passport.revoked", task, map("by", by));
    }

    private synchronized Object approvals(HttpExchange exchange, JsonNode body) {
        Task task = tasks.get(body.path("passport").asString(""));
        return task == null || !task.status.equals("active") ? null
                : map("grant", authority.approve(passportId(task), body.path("request_digest").asString("")));
    }

    // --- events, trust score and ledger

    synchronized void event(JsonNode event) {
        Task task = tasks.get(event.path("passport").asString(""));
        Map<String, Object> details = new LinkedHashMap<>();
        event.properties().forEach(p -> {
            if (!List.of("type", "passport", "agent").contains(p.getKey())) {
                details.put(p.getKey(), p.getValue().isInt() ? (Object) p.getValue().asInt()
                        : p.getValue().isBoolean() ? (Object) p.getValue().asBoolean() : p.getValue().asString());
            }
        });
        String type = event.path("type").asString("unknown");
        append(type, task, details);
        if (task == null || !task.status.equals("active")) {
            return;
        }
        double penalty = type.equals("egress.denied") ? 0.15
                : type.equals("request.denied") && event.path("status").asInt() == 403 && !event.path("code").asString("").equals("approval-required") ? 0.20 : 0;
        double before = task.score;
        task.score = Math.clamp(task.score + 0.02 * (0.8 - task.score) - penalty, 0, 1);
        task.scores.add(task.score);
        if (penalty > 0) {
            append("trust.changed", task, map("from", "%.2f".formatted(before), "to", "%.2f".formatted(task.score), "reason", type));
        }
        if (task.score < 0.4) {
            append("task.suspended", task, map("reason", "trust score %.2f".formatted(task.score)));
            revoke(task, "suspended", "trust-observer");
        } else if (task.score < 0.6) {
            authority.requireStepUp(passportId(task));
        }
    }

    private void append(String type, Task task, Map<String, Object> details) {
        Map<String, Object> subject = new TreeMap<>();
        if (task != null) {
            Map<String, Object> kya = child(task.claims, "kya");
            subject.put("task", child(kya, "task").get("name"));
            subject.put("passport", passportId(task));
            subject.put("principal", child(kya, "principal").get("sub"));
            subject.put("idp", child(kya, "principal").get("idp"));
        }
        // Sorted keys and no floating point numbers, so this is also the RFC 8785 canonical form.
        Map<String, Object> entry = new TreeMap<>(map("seq", ledger.size() + 1, "time",
                Instant.now().truncatedTo(ChronoUnit.SECONDS).toString(), "type", type, "subject", subject, "details", new TreeMap<>(details)));
        byte[] previous = HexFormat.of().parseHex(lastHash);
        byte[] canonical = DevAuthority.JSON.writeValueAsBytes(entry);
        byte[] both = java.util.Arrays.copyOf(previous, previous.length + canonical.length);
        System.arraycopy(canonical, 0, both, previous.length, canonical.length);
        String hash = HexFormat.of().formatHex(DevAuthority.sha256(both));
        ledger.add(map("entry", entry, "prev", lastHash, "hash", hash));
        lastHash = hash;
    }

    private synchronized Object entries(HttpExchange exchange, JsonNode body) {
        String query = exchange.getRequestURI().getQuery();
        int after = query != null && query.startsWith("after=") ? Integer.parseInt(query.substring(6)) : 0;
        return List.copyOf(ledger.subList(Math.min(after, ledger.size()), ledger.size()));
    }

    private synchronized Object checkpoint() {
        return map("checkpoint", authority.sign("kya-checkpoint+jwt", map("iss", authority.issuer(), "seq", ledger.size(),
                "hash", lastHash, "iat", Instant.now().getEpochSecond())));
    }

    // --- plumbing

    interface Handler {
        /** Returns the JSON answer, or null for "not found". */
        Object handle(HttpExchange exchange, JsonNode body);
    }

    private void route(String path, Handler handler) {
        authority.server().createContext(path, exchange -> {
            try {
                String expected = "Bearer " + serviceToken;
                String given = exchange.getRequestHeaders().getFirst("Authorization");
                if (given == null || !MessageDigest.isEqual(bytes(expected), bytes(given))) {
                    reply(exchange, 401, Map.of("error", "service token required"));
                    return;
                }
                byte[] body = exchange.getRequestBody().readAllBytes();
                Object answer = handler.handle(exchange, body.length == 0 ? DevAuthority.JSON.createObjectNode() : DevAuthority.JSON.readTree(body));
                reply(exchange, answer == null ? 404 : 200, answer == null ? Map.of("error", "not found") : answer);
            } catch (RuntimeException e) {
                reply(exchange, 400, Map.of("error", String.valueOf(e.getMessage())));
            }
        });
    }

    static void reply(HttpExchange exchange, int status, Object json) throws IOException {
        byte[] bytes = DevAuthority.JSON.writeValueAsBytes(json);
        exchange.getResponseHeaders().set("Content-Type", status < 400 ? "application/json" : "application/problem+json");
        exchange.sendResponseHeaders(status, bytes.length);
        exchange.getResponseBody().write(bytes);
        exchange.close();
    }

    private static byte[] bytes(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }

    private static double hundredths(double value) {
        return Math.round(value * 100) / 100.0;
    }

    private static final Map<String, Object> POLICY = map("name", "students-shopping", "groups", List.of("hacettepe-cs/design-team"),
            "images", List.of("ghcr.io/example/shopping-agent@sha256:*"), "models", List.of("anthropic/claude-*", "google/gemini-*"),
            "allowDebug", false, "ttl", "2h", "maxDelegationDepth", 2, "stepUpBelow", "0.6", "suspendBelow", "0.4");

    @Override
    public void close() {
        authority.close();
    }

    /** Starts the platform on 9100, the signing proxy on 3128 and the approval status endpoint on 3129. */
    public static void main(String[] args) throws Exception {
        System.setProperty("jdk.httpclient.allowRestrictedHeaders", "host");
        String token = System.getenv("KYA_SERVICE_TOKEN");
        if (token == null || token.isBlank()) {
            throw new IllegalStateException("KYA_SERVICE_TOKEN must be set");
        }
        String console = "http://127.0.0.1:8090";
        DevPlatform platform = new DevPlatform(9100, token, console);
        new DevSigningProxy(platform, 3128, 3129, console, token,
                Map.of("shop.example.com", "http://127.0.0.1:8080", "pay.example.com", "http://127.0.0.1:8081"));
        System.out.println("development platform on " + platform.url() + ", signing proxy on 127.0.0.1:3128");
    }
}
