package dev.kya.devkit;

import static dev.kya.devkit.DevAuthority.map;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/** Development stand-in for the signing proxy, for plain HTTP only, and for the runner's approval status endpoint. */
final class DevSigningProxy implements AutoCloseable {

    private final DevPlatform platform;
    private final String console;
    private final String token;
    private final Map<String, String> upstreams;
    private final HttpServer proxy;
    private final HttpServer runner;
    private final HttpClient http = HttpClient.newHttpClient();
    /** Approval id to passport id, so that a status can only be read for approvals opened here. */
    private final Map<String, String> approvals = new ConcurrentHashMap<>();

    DevSigningProxy(DevPlatform platform, int port, int runnerPort, String console, String token, Map<String, String> upstreams) throws IOException {
        this.platform = platform;
        this.console = console;
        this.token = token;
        this.upstreams = upstreams;
        proxy = HttpServer.create(new InetSocketAddress("127.0.0.1", port), 0);
        proxy.createContext("/", exchange -> guarded(exchange, this::forward));
        proxy.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
        proxy.start();
        runner = HttpServer.create(new InetSocketAddress("127.0.0.1", runnerPort), 0);
        runner.createContext("/kya/v1/approvals/", exchange -> guarded(exchange, this::status));
        runner.start();
    }

    private interface Step {
        void run(HttpExchange exchange) throws Exception;
    }

    private static void guarded(HttpExchange exchange, Step step) throws IOException {
        try {
            step.run(exchange);
        } catch (Exception e) {
            DevPlatform.reply(exchange, 502, Map.of("error", String.valueOf(e)));
        }
    }

    private void forward(HttpExchange exchange) throws Exception {
        DevPlatform.Task task = caller(exchange);
        URI uri = exchange.getRequestURI();
        if (task == null) {
            exchange.getResponseHeaders().set("Proxy-Authenticate", "Basic realm=\"kya\"");
            DevPlatform.reply(exchange, 407, Map.of("error", "unknown task"));
            return;
        }
        String host = uri.getHost();
        String target = uri.getRawPath() + (uri.getRawQuery() == null ? "" : "?" + uri.getRawQuery());
        String method = exchange.getRequestMethod();
        String passport = DevPlatform.passportId(task);
        List<?> allowed = (List<?>) DevPlatform.child(DevPlatform.child(task.claims, "kya"), "visa").get("hosts");
        if (host == null || !allowed.contains(host) || !upstreams.containsKey(host)) {
            platform.event(DevAuthority.JSON.valueToTree(map("type", "egress.denied", "passport", passport,
                    "host", String.valueOf(host), "method", method, "path", uri.getRawPath())));
            DevPlatform.reply(exchange, 403, map("type", "https://kya.dev/problems/host-not-allowed", "reason", "the visa does not include " + host));
            return;
        }

        String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
        String digest = VectorGenerator.digest(method, host, target, body);
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(upstreams.get(host) + target)).header("Host", host)
                .method(method, body.isEmpty() ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body));
        String contentType = exchange.getRequestHeaders().getFirst("Content-Type");
        if (contentType != null) {
            request.header("Content-Type", contentType);
        }
        task.signer.sign(method, host, target, body.isEmpty() ? null : body).forEach(request::header);
        JsonNode grant = call("GET", "/internal/v1/grants?passport=" + passport + "&request_digest="
                + java.net.URLEncoder.encode(digest, StandardCharsets.UTF_8), null);
        if (grant != null) {
            request.header("KYA-Approval", grant.path("grant").asString());
        }
        HttpResponse<byte[]> response = http.send(request.build(), HttpResponse.BodyHandlers.ofByteArray());

        byte[] answer = response.body();
        if (response.statusCode() == 403) {
            answer = openApproval(exchange, passport, method, host, target, body, answer);
        }
        response.headers().firstValue("Content-Type").ifPresent(type -> exchange.getResponseHeaders().set("Content-Type", type));
        exchange.sendResponseHeaders(response.statusCode(), answer.length == 0 ? -1 : answer.length);
        if (answer.length > 0) {
            exchange.getResponseBody().write(answer);
        }
        exchange.close();
    }

    /** Tells the agent how to follow the approval; any other answer passes through unchanged. */
    private byte[] openApproval(HttpExchange exchange, String passport, String method, String host, String target, String body, byte[] answer) throws Exception {
        if (!(DevAuthority.JSON.readTree(answer) instanceof ObjectNode problem) || !problem.path("type").asString("").endsWith("/approval-required")) {
            return answer;
        }
        JsonNode opened = call("POST", "/internal/v1/approvals", map("passport", passport, "method", method, "host", host, "target", target,
                "body", Base64.getEncoder().encodeToString(body.getBytes(StandardCharsets.UTF_8)), "reason", problem.path("reason").asString(""),
                "request_digest", problem.path("request_digest").asString(""),
                "justification", exchange.getRequestHeaders().getFirst("KYA-Justification")));
        if (opened == null) {
            return answer;
        }
        String id = opened.path("approval_id").asString();
        approvals.put(id, passport);
        problem.remove("request_digest");
        problem.put("approval_id", id).put("status_url", "http://127.0.0.1:" + runner.getAddress().getPort() + "/kya/v1/approvals/" + id)
                .put("expires_at", opened.path("expires_at").asString());
        exchange.getResponseHeaders().set("Retry-After", "30");
        return DevAuthority.JSON.writeValueAsBytes(problem);
    }

    private void status(HttpExchange exchange) throws Exception {
        String id = exchange.getRequestURI().getPath().replaceAll(".*/", "");
        String passport = approvals.get(id);
        JsonNode status = passport == null ? null : call("GET", "/internal/v1/approvals/" + id + "?passport=" + passport, null);
        DevPlatform.reply(exchange, status == null ? 404 : 200, status == null ? Map.of("error", "not found") : status);
    }

    private DevPlatform.Task caller(HttpExchange exchange) {
        String header = exchange.getRequestHeaders().getFirst("Proxy-Authorization");
        if (header == null || !header.startsWith("Basic ")) {
            return null;
        }
        String[] parts = new String(Base64.getDecoder().decode(header.substring(6)), StandardCharsets.UTF_8).split(":", 2);
        return parts.length == 2 ? platform.byCredential(parts[1]) : null;
    }

    private JsonNode call(String method, String path, Object body) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(console + path)).header("Authorization", "Bearer " + token)
                .header("Content-Type", "application/json").method(method, body == null ? HttpRequest.BodyPublishers.noBody()
                        : HttpRequest.BodyPublishers.ofString(DevAuthority.JSON.writeValueAsString(body))).build();
        HttpResponse<String> response = http.send(request, HttpResponse.BodyHandlers.ofString());
        return response.statusCode() == 200 ? DevAuthority.JSON.readTree(response.body()) : null;
    }

    @Override
    public void close() {
        proxy.stop(0);
        runner.stop(0);
    }
}
