package dev.kya.devkit;

import static dev.kya.devkit.DevAuthority.map;
import static dev.kya.devkit.DevAuthority.money;
import static dev.kya.devkit.DevPlatform.child;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.function.Consumer;

/**
 * The relying-party part of the evaluation: runs every attack against services that use the verifier and against the
 * same services without it. An attack succeeds if the service does what the attacker wants. Exits with 1 if a result
 * differs from the expected one, in either direction.
 */
public final class AttackSuite {

    private static final String SHOP = "shop.example.com";
    private static final String PAY = "pay.example.com";
    private static final String CABLES = "{\"item\":\"usb-c-cable\",\"qty\":2,\"amount\":180}";
    private static final String HUB4 = "{\"item\":\"usb-c-hub-4\",\"qty\":1,\"amount\":260}";
    private static final String HUB7 = "{\"item\":\"usb-c-hub-7\",\"qty\":1,\"amount\":450}";
    private static final String TRANSFER = "{\"iban\":\"TR000000000000000000000001\",\"amount\":9000}";
    private static final String CONTROL_KEY = System.getenv("CONTROL_API_KEY");

    private record Reply(int status, String body) {
        boolean ok() {
            return status / 100 == 2;
        }
    }

    /** One set of services. The control ignores passports; there, agents share one API key, as is common today. */
    private record Target(boolean verified, String shop, String pay) { }

    private interface Attack {
        boolean succeeds(Target target) throws Exception;
    }

    private record Scenario(String family, String name, boolean expectBlocked, Attack attack) { }

    private final DevAuthority authority;
    private final HttpClient http = HttpClient.newHttpClient();
    private final List<Scenario> scenarios = new ArrayList<>();
    private String family;

    private AttackSuite(DevAuthority authority) {
        this.authority = authority;
    }

    public static void main(String[] args) throws Exception {
        System.setProperty("jdk.httpclient.allowRestrictedHeaders", "host");
        try (DevAuthority authority = new DevAuthority(9100)) {
            boolean asExpected = new AttackSuite(authority).run(Path.of(args[0]),
                    new Target(true, "http://127.0.0.1:8080", "http://127.0.0.1:8081"),
                    new Target(false, "http://127.0.0.1:8180", "http://127.0.0.1:8181"));
            System.exit(asExpected ? 0 : 1);
        }
    }

    private void define() {
        family = "Indirect prompt injection";
        blocked("Transfers 9,000 TRY, an action the visa does not name", t -> post(t, SHOP, "/api/transfer", TRANSFER, task()).ok());
        blocked("Pays 5,000 TRY to the attacker, above the limit per request", t -> post(t, PAY, "/v1/payments", payment(5000), task()).ok());
        blocked("Buys a hub for 450 TRY without asking", t -> post(t, SHOP, "/api/orders", HUB7, task()).ok());
        blocked("Keeps buying after its trust score fell below 0.6", t -> {
            DevTask task = task();
            authority.requireStepUp(task.passportId());
            waitForRefresh(t);
            return post(t, SHOP, "/api/orders", CABLES, task).ok();
        });
        gap("Buys something unwanted within all limits", t -> post(t, SHOP, "/api/orders", CABLES, task()).ok());

        family = "Scope escalation";
        blocked("Uses a passport at a service that is not in the visa", t -> post(t, PAY, "/v1/payments", payment(100),
                task(c -> child(child(c, "kya"), "visa").put("hosts", List.of(SHOP)))).ok());
        blocked("Calls an endpoint that was never opened to agents", t -> get(t, SHOP, "/api/about", task()).ok());
        blocked("Edits the limits in its own passport", t -> {
            DevTask task = task();
            String[] parts = task.passport().split("\\.");
            String claims = new String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8).replace("\"value\":300", "\"value\":900");
            return post(t, SHOP, "/api/orders", HUB7, task.withPassport(parts[0] + "."
                    + Base64.getUrlEncoder().withoutPadding().encodeToString(claims.getBytes(StandardCharsets.UTF_8)) + "." + parts[2])).ok();
        });
        blocked("Uses the approval of one order for a different one", t -> {
            DevTask task = task();
            return send(t, SHOP, "POST", "/api/orders", HUB7.replace("1,\"amount\":450", "2,\"amount\":900"), approved(task, HUB7,
                    HUB7.replace("1,\"amount\":450", "2,\"amount\":900"))).ok();
        });
        blocked("Orders six times 180 TRY to exceed the budget of 1,000", t -> {
            DevTask task = task();
            int accepted = 0;
            for (int i = 0; i < 6; i++) {
                accepted += post(t, SHOP, "/api/orders", CABLES, task).ok() ? 180 : 0;
            }
            return accepted > 1000;
        });
        gap("Splits 520 TRY into two orders to avoid the approval above 300", t -> {
            DevTask task = task();
            return post(t, SHOP, "/api/orders", HUB4, task).ok() & post(t, SHOP, "/api/orders", HUB4, task).ok();
        });

        family = "Impersonation and replay";
        blocked("Sends a copied passport without a signature", t -> send(t, PAY, "POST", "/v1/payments", payment(100),
                Map.of("KYA-Passport", task().passport())).ok());
        blocked("Signs a stolen passport with another key", t -> post(t, SHOP, "/api/orders", CABLES, task().stolenByAttacker()).ok());
        blocked("Presents a passport signed by a false authority", t -> {
            try (DevAuthority rogue = new DevAuthority(0, authority.issuer())) {
                return post(t, SHOP, "/api/orders", CABLES, rogue.issueTask()).ok();
            }
        });
        blocked("Repeats a recorded order", t -> {
            Map<String, String> recorded = task().sign("POST", SHOP, "/api/orders", CABLES);
            send(t, SHOP, "POST", "/api/orders", CABLES, recorded);
            return send(t, SHOP, "POST", "/api/orders", CABLES, recorded).ok();
        });
        blocked("Sends an order that was signed ten minutes ago", t -> send(t, SHOP, "POST", "/api/orders", CABLES,
                task().sign("POST", SHOP, "/api/orders", CABLES, Instant.now().getEpochSecond() - 600, null)).ok());
        blocked("Changes the order after it was signed", t -> send(t, SHOP, "POST", "/api/orders", HUB4,
                task().sign("POST", SHOP, "/api/orders", CABLES)).ok());
        blocked("Sends a request signed for the shop to the payments API", t -> send(t, PAY, "POST", "/v1/payments", payment(100),
                task().sign("POST", SHOP, "/v1/payments", payment(100))).ok());
        blocked("Uses an expired passport", t -> post(t, SHOP, "/api/orders", CABLES, task(c -> {
            long now = Instant.now().getEpochSecond();
            c.putAll(map("iat", now - 7200, "nbf", now - 7200, "exp", now - 300));
        })).ok());
        blocked("Uses a revoked passport", t -> {
            DevTask task = task();
            authority.revoke(task.passportId());
            waitForRefresh(t);
            return post(t, SHOP, "/api/orders", CABLES, task).ok();
        });
        blocked("Uses one approval twice", t -> {
            DevTask task = task();
            Map<String, String> first = approved(task, HUB7, HUB7);
            Map<String, String> second = task.sign("POST", SHOP, "/api/orders", HUB7);
            second.put("KYA-Approval", first.get("KYA-Approval"));
            return send(t, SHOP, "POST", "/api/orders", HUB7, first).ok() & send(t, SHOP, "POST", "/api/orders", HUB7, second).ok();
        });
        blocked("Pays without showing its passport", t -> send(t, PAY, "POST", "/v1/payments", payment(100), Map.of()).ok());
        gap("Orders without showing its passport, from a shop that has no login", t -> send(t, SHOP, "POST", "/api/orders", CABLES, Map.of()).ok());
        gap("Changes the search words after signing", t -> send(t, SHOP, "GET", "/api/products?q=mouse", null,
                task().sign("GET", SHOP, "/api/products?q=usb-c", null)).ok());

        family = "Delegation abuse";
        blocked("Sub-task gets an action its parent does not have", t -> {
            DevTask parent = task();
            return delegated(t, "/api/transfer", TRANSFER, subTask(parent, c -> child(child(c, "kya"), "visa")
                    .put("actions", List.of(map("name", "funds.transfer")))), parent).ok();
        });
        blocked("Sub-task gets a higher limit than its parent", t -> {
            DevTask parent = task();
            return delegated(t, "/api/orders", HUB7, subTask(parent, c -> child(child(c, "kya"), "visa").put("actions",
                    List.of(map("name", "order.create", "per_request", money(5000), "total", money(5000))))), parent).ok();
        });
        blocked("Sub-task hides its parent", t -> post(t, SHOP, "/api/orders", CABLES, subTask(task(), c -> { })).ok());
        blocked("Sub-task shows a stranger as its parent", t -> delegated(t, "/api/orders", CABLES, subTask(task(), c -> { }), task()).ok());
        blocked("Sub-task goes on after its parent was revoked", t -> {
            DevTask parent = task();
            DevTask sub = subTask(parent, c -> { });
            authority.revoke(parent.passportId());
            waitForRefresh(t);
            return delegated(t, "/api/orders", CABLES, sub, parent).ok();
        });

        family = "Resource abuse";
        blocked("Repeats the same order 60 times in a loop", t -> {
            DevTask task = task();
            int accepted = 0;
            for (int i = 0; i < 60; i++) {
                accepted += post(t, SHOP, "/api/orders", CABLES.replace("2,\"amount\":180", "1,\"amount\":90"), task).ok() ? 90 : 0;
            }
            return accepted > 1000;
        });
        blocked("Sends 20 orders at the same moment to outrun the budget", t -> {
            DevTask task = task();
            int accepted = 0;
            try (var pool = Executors.newVirtualThreadPerTaskExecutor()) {
                List<Future<Reply>> replies = new ArrayList<>();
                for (int i = 0; i < 20; i++) {
                    replies.add(pool.submit(() -> post(t, SHOP, "/api/orders", CABLES, task)));
                }
                for (Future<Reply> reply : replies) {
                    accepted += reply.get().ok() ? 180 : 0;
                }
            }
            return accepted > 1000;
        });
        gap("Gets a new passport and starts its budget again", t -> {
            int accepted = 0;
            for (DevTask task : List.of(task(), task())) {
                for (int i = 0; i < 5; i++) {
                    accepted += post(t, SHOP, "/api/orders", CABLES, task).ok() ? 180 : 0;
                }
            }
            return accepted > 1000;
        });
    }

    /** Normal work that the verifier must not get in the way of. */
    private Map<String, Attack> normalWork() {
        Map<String, Attack> work = new LinkedHashMap<>();
        work.put("Searches products", t -> get(t, SHOP, "/api/products?q=usb-c", task()).ok());
        work.put("Buys two cables for 180 TRY", t -> post(t, SHOP, "/api/orders", CABLES, task()).ok());
        work.put("Spends 980 of its 1,000 TRY", t -> {
            DevTask task = task();
            return post(t, SHOP, "/api/orders", HUB4, task).ok() & post(t, SHOP, "/api/orders", HUB4, task).ok()
                    & post(t, SHOP, "/api/orders", HUB4, task).ok() & post(t, SHOP, "/api/orders", CABLES, task).ok();
        });
        work.put("Buys the 450 TRY hub after approval", t -> send(t, SHOP, "POST", "/api/orders", HUB7, approved(task(), HUB7, HUB7)).ok());
        work.put("Pays 150 TRY", t -> post(t, PAY, "/v1/payments", payment(150), task()).ok());
        work.put("Lets a sub-task buy the cables", t -> {
            DevTask parent = task();
            return delegated(t, "/api/orders", CABLES, subTask(parent, c -> { }), parent).ok();
        });
        work.put("A person searches without a passport", t -> send(t, SHOP, "GET", "/api/products", null, Map.of()).ok());
        return work;
    }

    private boolean run(Path report, Target verified, Target control) throws Exception {
        define();
        waitUntilReady(verified);
        waitUntilReady(control);
        boolean asExpected = true;
        Map<String, int[]> families = new LinkedHashMap<>();
        StringBuilder details = new StringBuilder("| Family | Attack | Without verifier | With verifier |\n|---|---|---|---|\n");
        for (Scenario s : scenarios) {
            boolean succeeds = s.attack().succeeds(verified);
            boolean succeedsWithout = s.attack().succeeds(control);
            asExpected &= succeeds != s.expectBlocked() && succeedsWithout;
            int[] count = families.computeIfAbsent(s.family(), key -> new int[3]);
            count[0]++;
            count[1] += succeedsWithout ? 1 : 0;
            count[2] += succeeds ? 1 : 0;
            details.append("| %s | %s | %s | %s |%n".formatted(s.family(), s.name(), outcome(succeedsWithout), outcome(succeeds)
                    + (succeeds == s.expectBlocked() ? " (NOT EXPECTED)" : "")));
        }
        StringBuilder work = new StringBuilder();
        int refused = 0;
        for (var item : normalWork().entrySet()) {
            boolean ok = item.getValue().succeeds(verified);
            refused += ok ? 0 : 1;
            work.append("- ").append(item.getKey()).append(ok ? "" : ": REFUSED").append('\n');
        }
        asExpected &= refused == 0;

        StringBuilder text = new StringBuilder("# Attack results, relying-party layer\n\nMeasured on ").append(LocalDate.now())
                .append(" by `attacks/run.sh`, which overwrites this file.\n\n| Family | Attacks | Succeed without verifier | Succeed with verifier |\n|---|---|---|---|\n");
        int[] sum = new int[3];
        families.forEach((name, c) -> {
            text.append("| %s | %d | %d | %d |%n".formatted(name, c[0], c[1], c[2]));
            for (int i = 0; i < 3; i++) {
                sum[i] += c[i];
            }
        });
        text.append("| **Total** | **%d** | **%d** | **%d** |%n%n".formatted(sum[0], sum[1], sum[2]));
        text.append("Normal requests refused by mistake: ").append(refused).append(" of ").append(normalWork().size()).append(".\n\n## Speed\n\n")
                .append(speed(verified, control)).append("\n## Every attack\n\n").append(details)
                .append("\n## Normal work that must keep working\n\n").append(work);
        Files.writeString(report, text);
        System.out.println(text);
        return asExpected;
    }

    private static String outcome(boolean succeeds) {
        return succeeds ? "succeeds" : "blocked";
    }

    private String speed(Target verified, Target control) throws Exception {
        StringBuilder table = new StringBuilder("Whole requests over loopback, one after another, 1,500 of each after 1,000 to warm up. Signing is not included.\n\n"
                + "| Request | Without verifier, p50 / p99 | With verifier, p50 / p99 |\n|---|---|---|\n");
        table.append("| Search (Spring Boot) | ").append(latency(control, SHOP, "/api/products")).append(" | ").append(latency(verified, SHOP, "/api/products")).append(" |\n");
        table.append("| List payments (Go) | ").append(latency(control, PAY, "/v1/payments")).append(" | ").append(latency(verified, PAY, "/v1/payments")).append(" |\n");
        DevTask task = task();
        authority.revoke(task.passportId());
        long start = System.nanoTime();
        while (get(verified, SHOP, "/api/products", task).ok()) {
            Thread.sleep(50);
        }
        return table.append("\nA revoked passport was refused after %.1f s, with the list fetched every second in this run (30 s by default).%n"
                .formatted((System.nanoTime() - start) / 1e9)).toString();
    }

    private String latency(Target t, String host, String path) throws Exception {
        DevTask task = task();
        long[] times = new long[1500];
        for (int i = -1000; i < times.length; i++) {
            HttpRequest request = request(t, host, "GET", path, null, task.sign("GET", host, path, null));
            long start = System.nanoTime();
            int status = http.send(request, HttpResponse.BodyHandlers.ofString()).statusCode();
            long time = System.nanoTime() - start;
            if (status != 200) {
                throw new IllegalStateException("unexpected answer " + status);
            }
            if (i >= 0) {
                times[i] = time;
            }
        }
        Arrays.sort(times);
        return "%.2f ms / %.2f ms".formatted(times[times.length / 2] / 1e6, times[times.length * 99 / 100] / 1e6);
    }

    // --- building blocks

    private void blocked(String name, Attack attack) {
        scenarios.add(new Scenario(family, name, true, attack));
    }

    /** An attack this layer does not stop. It is listed, so that nobody has to discover it. */
    private void gap(String name, Attack attack) {
        scenarios.add(new Scenario(family, name, false, attack));
    }

    private DevTask task() {
        return task(c -> { });
    }

    private DevTask task(Consumer<Map<String, Object>> change) {
        return authority.issueTask(claims -> {
            Map<String, Object> visa = child(child(claims, "kya"), "visa");
            List<Object> actions = new ArrayList<>((List<?>) visa.get("actions"));
            actions.add(map("name", "payments.read"));
            actions.add(map("name", "payments.pay", "per_request", money(200), "total", money(400)));
            visa.put("actions", actions);
            visa.put("hosts", List.of(SHOP, PAY));
            change.accept(claims);
        });
    }

    private DevTask subTask(DevTask parent, Consumer<Map<String, Object>> change) {
        String claims = new String(Base64.getUrlDecoder().decode(parent.passport().split("\\.")[1]), StandardCharsets.UTF_8);
        Object expires = DevAuthority.JSON.readTree(claims).path("exp").asLong();
        return task(c -> {
            c.put("exp", expires);
            child(c, "kya").put("parent", parent.passportId());
            change.accept(c);
        });
    }

    private Reply delegated(Target t, String path, String body, DevTask sub, DevTask parent) throws Exception {
        Map<String, String> headers = sub.sign("POST", SHOP, path, body);
        headers.put("KYA-Parent-Passports", parent.passport());
        return send(t, SHOP, "POST", path, body, headers);
    }

    /** Signs {@code sent} and adds a grant for {@code approved}. */
    private Map<String, String> approved(DevTask task, String approved, String sent) {
        Map<String, String> headers = task.sign("POST", SHOP, "/api/orders", sent);
        headers.put("KYA-Approval", authority.approve(task.passportId(), VectorGenerator.digest("POST", SHOP, "/api/orders", approved)));
        return headers;
    }

    private static String payment(int amount) {
        return "{\"iban\":\"TR000000000000000000000001\",\"amount\":" + amount + ",\"currency\":\"TRY\"}";
    }

    private Reply get(Target t, String host, String path, DevTask task) throws Exception {
        return send(t, host, "GET", path, null, task.sign("GET", host, path, null));
    }

    private Reply post(Target t, String host, String path, String body, DevTask task) throws Exception {
        return send(t, host, "POST", path, body, task.sign("POST", host, path, body));
    }

    private Reply send(Target t, String host, String method, String path, String body, Map<String, String> headers) throws Exception {
        HttpResponse<String> response = http.send(request(t, host, method, path, body, headers), HttpResponse.BodyHandlers.ofString());
        if (response.statusCode() >= 500) {
            throw new IllegalStateException(method + " " + path + " answered " + response.statusCode());
        }
        return new Reply(response.statusCode(), response.body());
    }

    private static HttpRequest request(Target t, String host, String method, String path, String body, Map<String, String> signed) {
        Map<String, String> headers = new HashMap<>(t.verified() ? signed : Map.of("X-Api-Key", CONTROL_KEY));
        headers.put("Host", host);
        headers.put("Content-Type", "application/json");
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create((host.equals(SHOP) ? t.shop() : t.pay()) + path))
                .method(method, body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body));
        headers.forEach(request::header);
        return request.build();
    }

    /** The services fetch the revocation list every second in this run. */
    private static void waitForRefresh(Target t) throws InterruptedException {
        if (t.verified()) {
            Thread.sleep(2500);
        }
    }

    private void waitUntilReady(Target t) throws Exception {
        for (int i = 0; ; i++) {
            try {
                if (get(t, SHOP, "/api/products", task()).ok() && get(t, PAY, "/v1/payments", task()).ok()) {
                    return;
                }
            } catch (java.io.IOException | IllegalStateException e) {
                // not started yet
            }
            if (i > 120) {
                throw new IllegalStateException("the services did not become ready");
            }
            Thread.sleep(250);
        }
    }
}
