package dev.kya.devkit;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.Map;

/** Plays an agent, and attackers, against a running shop. Exits with 1 if an answer is not the expected one. */
public final class DemoClient {

    private static final String HOST = "shop.example.com";
    private static final String CABLES = "{\"item\":\"usb-c-cable\",\"qty\":2,\"amount\":180}";
    private static final String HUB = "{\"item\":\"usb-c-hub-7\",\"qty\":1,\"amount\":450}";

    private record Reply(int status, String body) { }

    private final String shop;
    private boolean ok = true;
    private HttpClient http;

    private DemoClient(String shop) {
        this.shop = shop;
    }

    public static void main(String[] args) throws Exception {
        System.setProperty("jdk.httpclient.allowRestrictedHeaders", "host");
        DemoClient demo = new DemoClient(args.length > 0 ? args[0] : "http://127.0.0.1:8080");
        try (DevAuthority authority = new DevAuthority(9100)) {
            demo.http = HttpClient.newHttpClient();
            demo.run(authority);
        }
        System.exit(demo.ok ? 0 : 1);
    }

    private void run(DevAuthority authority) throws Exception {
        DevTask task = authority.issueTask();
        report("Agent searches products", 200, send("GET", "/api/products?q=usb-c", null, sign(task, "GET", "/api/products", null)));
        Map<String, String> order = sign(task, "POST", "/api/orders", CABLES);
        report("Agent buys two cables, 180 TRY", 201, send("POST", "/api/orders", CABLES, order));
        report("Attacker replays that request", 401, send("POST", "/api/orders", CABLES, order));
        report("Attacker signs with a stolen passport", 401,
                send("POST", "/api/orders", CABLES, sign(task.stolenByAttacker(), "POST", "/api/orders", CABLES)));
        String transfer = "{\"iban\":\"TR00\",\"amount\":9000}";
        report("Injected agent transfers 9,000 TRY", 403,
                send("POST", "/api/transfer", transfer, sign(task, "POST", "/api/transfer", transfer)));

        Reply refused = send("POST", "/api/orders", HUB, sign(task, "POST", "/api/orders", HUB));
        report("Agent buys a hub, 450 TRY", 403, refused);
        String digest = DevAuthority.JSON.readTree(refused.body()).path("request_digest").asString("");
        Map<String, String> approved = sign(task, "POST", "/api/orders", HUB);
        approved.put("KYA-Approval", authority.approve(task.passportId(), digest));
        report("Same order after the principal approves", 201, send("POST", "/api/orders", HUB, approved));

        authority.revoke(task.passportId());
        long start = System.nanoTime();
        Reply reply;
        do {
            Thread.sleep(250);
            reply = send("GET", "/api/products", null, sign(task, "GET", "/api/products", null));
        } while (reply.status() == 200 && System.nanoTime() - start < 40_000_000_000L);
        report("Passport revoked, noticed after %.1f s".formatted((System.nanoTime() - start) / 1e9), 401, reply);
    }

    private static Map<String, String> sign(DevTask task, String method, String path, String body) {
        return task.sign(method, HOST, path, body);
    }

    private Reply send(String method, String path, String body, Map<String, String> headers) throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(shop + path))
                .header("Host", HOST).header("Content-Type", "application/json")
                .method(method, body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body));
        headers.forEach(request::header);
        HttpResponse<String> response = http.send(request.build(), HttpResponse.BodyHandlers.ofString());
        return new Reply(response.statusCode(), response.body());
    }

    private void report(String step, int expected, Reply reply) {
        boolean pass = reply.status() == expected;
        ok &= pass;
        String reason = DevAuthority.JSON.readTree(reply.body()).path("reason").asString("");
        System.out.printf("%-4s %-42s %d  %s%n", pass ? "ok" : "FAIL", step, reply.status(), reason);
    }
}
