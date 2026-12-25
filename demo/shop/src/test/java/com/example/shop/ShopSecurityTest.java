package com.example.shop;

import static dev.kya.devkit.DevAuthority.map;
import static dev.kya.devkit.DevAuthority.money;
import static org.assertj.core.api.Assertions.assertThat;

import dev.kya.devkit.DevAuthority;
import dev.kya.devkit.DevTask;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.Executors;
import java.util.function.Consumer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** Real HTTP requests against the running shop, signed by the development signer. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class ShopSecurityTest {

    static final String HOST = "shop.example.com";
    static final String CABLES = "{\"item\":\"usb-c-cable\",\"qty\":2,\"amount\":180}";
    static final String HUB = "{\"item\":\"usb-c-hub-7\",\"qty\":1,\"amount\":450}";
    static final String SOLD_OUT = "{\"item\":\"usb-c-dock\",\"qty\":1,\"amount\":180}";
    static final JsonMapper JSON = JsonMapper.builder().build();
    static final DevAuthority authority = startAuthority();
    static HttpClient http;

    @Value("${local.server.port}")
    int port;

    static DevAuthority startAuthority() {
        System.setProperty("jdk.httpclient.allowRestrictedHeaders", "host");
        try {
            return new DevAuthority(0);
        } catch (java.io.IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        registry.add("kya.issuer", authority::issuer);
        registry.add("kya.revocation-refresh", () -> "1s");
        registry.add("kya.max-body-size", () -> "10KB");
    }

    @AfterAll
    static void stop() {
        authority.close();
    }

    record Reply(int status, String code, JsonNode json) { }

    Reply send(String method, String path, String body, Map<String, String> headers) {
        try {
            if (http == null) {
                http = HttpClient.newHttpClient();
            }
            HttpRequest.Builder request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path))
                    .header("Host", HOST).header("Content-Type", "application/json")
                    .method(method, body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body));
            headers.forEach(request::header);
            HttpResponse<String> response = http.send(request.build(), HttpResponse.BodyHandlers.ofString());
            boolean json = response.headers().firstValue("Content-Type").orElse("").contains("json");
            JsonNode node = json ? JSON.readTree(response.body()) : JSON.nullNode();
            return new Reply(response.statusCode(), node.path("type").asString("").replace("https://kya.dev/problems/", ""), node);
        } catch (Exception e) {
            throw new AssertionError(e);
        }
    }

    Reply signed(DevTask task, String method, String path, String body) {
        return send(method, path, body, task.sign(method, HOST, path, body));
    }

    Reply order(DevTask task, String body) {
        return signed(task, "POST", "/api/orders", body);
    }

    static void expect(Reply reply, int status, String code) {
        assertThat(reply.status() + " " + reply.code()).isEqualTo(status + " " + code);
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> at(Map<String, Object> claims, String... path) {
        for (String key : path) {
            claims = (Map<String, Object>) claims.get(key);
        }
        return claims;
    }

    // --- allowed

    @Test
    void agentBrowsesAndBuysOnBehalfOfItsPrincipal() {
        DevTask task = authority.issueTask();
        assertThat(signed(task, "GET", "/api/products?q=usb-c", null).json()).hasSize(4);

        Reply reply = order(task, CABLES);
        assertThat(reply.status()).isEqualTo(201);
        assertThat(reply.json().path("placedByAgent").asString()).isEqualTo("spiffe://kya.dev/ns/default/task/shop-7f3a");
        assertThat(reply.json().path("onBehalfOf").asString()).isEqualTo("alper@cs.example.edu");
    }

    @Test
    void humansAreNotAffected() {
        assertThat(send("GET", "/api/products", null, Map.of()).status()).isEqualTo(200);
        assertThat(send("GET", "/api/about", null, Map.of()).status()).isEqualTo(200);
        Reply order = send("POST", "/api/orders", HUB, Map.of());
        assertThat(order.status()).isEqualTo(201);
        assertThat(order.json().path("placedByAgent").isNull()).isTrue();
    }

    // --- who sent it (401)

    @Test
    void replayedRequestIsRejected() {
        Map<String, String> headers = authority.issueTask().sign("POST", HOST, "/api/orders", CABLES);
        assertThat(send("POST", "/api/orders", CABLES, headers).status()).isEqualTo(201);
        expect(send("POST", "/api/orders", CABLES, headers), 401, "replayed");
    }

    @Test
    void onlyOneOfManySimultaneousReplaysSucceeds() throws Exception {
        Map<String, String> headers = authority.issueTask().sign("POST", HOST, "/api/orders", CABLES);
        assertThat(inParallel(20, () -> send("POST", "/api/orders", CABLES, headers).status())).containsOnlyOnce(201);
    }

    @Test
    void changedRequestIsRejected() {
        DevTask task = authority.issueTask();
        expect(send("POST", "/api/orders", HUB, task.sign("POST", HOST, "/api/orders", CABLES)), 401, "body-mismatch");
        expect(send("POST", "/api/transfer", CABLES, task.sign("POST", HOST, "/api/orders", CABLES)), 401, "signature-invalid");
        Map<String, String> headers = task.sign("POST", HOST, "/api/orders", CABLES);
        headers.remove("Content-Digest");
        expect(send("POST", "/api/orders", CABLES, headers), 401, "body-mismatch");
    }

    @Test
    void stolenPassportIsUselessWithoutTheTaskKey() {
        expect(order(authority.issueTask().stolenByAttacker(), CABLES), 401, "signature-invalid");
    }

    @Test
    void passportWithoutSignatureIsRejected() {
        expect(send("POST", "/api/orders", CABLES, Map.of("KYA-Passport", authority.issueTask().passport())), 401, "signature-missing");
    }

    @ParameterizedTest
    @ValueSource(strings = {"@method", "@authority", "@path", "signature-agent", "kya-passport", "content-digest"})
    void everyRequiredComponentMustBeSigned(String omitted) {
        Map<String, String> headers = authority.issueTask()
                .sign("POST", HOST, "/api/orders", CABLES, Instant.now().getEpochSecond(), omitted);
        expect(send("POST", "/api/orders", CABLES, headers), 401, "signature-invalid");
    }

    @ParameterizedTest
    @ValueSource(ints = {-65, 65})
    void signatureMustBeFresh(int offset) {
        Map<String, String> headers = authority.issueTask()
                .sign("POST", HOST, "/api/orders", CABLES, Instant.now().getEpochSecond() + offset, null);
        expect(send("POST", "/api/orders", CABLES, headers), 401, "signature-expired");
    }

    @Test
    void requestForAnotherShopIsRejected() {
        Map<String, String> headers = authority.issueTask().sign("POST", "other.example.com", "/api/orders", CABLES);
        expect(send("POST", "/api/orders", CABLES, headers), 401, "signature-invalid");
        headers = authority.issueTask().sign("POST", "other.example.com", "/api/orders", CABLES);
        headers.put("Host", "other.example.com");
        assertThat(sendToOtherHost(headers).code()).isEqualTo("wrong-host");
    }

    private Reply sendToOtherHost(Map<String, String> headers) {
        try {
            HttpRequest.Builder request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/api/orders"))
                    .header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString(CABLES));
            headers.forEach(request::header);
            JsonNode node = JSON.readTree(HttpClient.newHttpClient().send(request.build(), HttpResponse.BodyHandlers.ofString()).body());
            return new Reply(node.path("status").asInt(), node.path("type").asString().replace("https://kya.dev/problems/", ""), node);
        } catch (Exception e) {
            throw new AssertionError(e);
        }
    }

    @Test
    void passportMustBeCurrentAndForUs() {
        long now = Instant.now().getEpochSecond();
        expect(order(authority.issueTask(c -> c.put("exp", now - 1)), CABLES), 401, "passport-expired");
        expect(order(authority.issueTask(c -> c.put("nbf", now + 100)), CABLES), 401, "passport-expired");
        expect(order(authority.issueTask(c -> c.put("aud", "bank.example.com")), CABLES), 401, "passport-invalid");
        expect(order(authority.issueTask(c -> c.put("iss", "https://evil.example")), CABLES), 401, "passport-invalid");
        assertThat(order(authority.issueTask(c -> c.put("aud", List.of("bank.example.com", HOST))), CABLES).status()).isEqualTo(201);
    }

    @Test
    void forgedPassportIsRejected() throws Exception {
        try (DevAuthority forger = new DevAuthority(0)) {
            Consumer<Map<String, Object>> pretend = c -> c.put("iss", authority.issuer());
            Map<String, String> headers = forger.issueTask(pretend).sign("POST", HOST, "/api/orders", CABLES);
            expect(send("POST", "/api/orders", CABLES, headers), 401, "signature-invalid");
            // Even when it names the right signature agent, our authority never signed it.
            headers.put("Signature-Agent", "\"" + authority.issuer() + "\"");
            expect(send("POST", "/api/orders", CABLES, headers), 401, "passport-invalid");
        }
    }

    @Test
    void unsignedJwtIsRejected() {
        String passport = authority.issueTask().passport();
        String none = Base64.getUrlEncoder().withoutPadding()
                .encodeToString("{\"alg\":\"none\"}".getBytes(StandardCharsets.UTF_8));
        Map<String, String> headers = authority.issueTask().sign("POST", HOST, "/api/orders", CABLES);
        headers.put("KYA-Passport", none + "." + passport.split("\\.")[1] + ".");
        expect(send("POST", "/api/orders", CABLES, headers), 401, "passport-invalid");
    }

    @Test
    void revokedPassportStopsWorking() throws Exception {
        DevTask task = authority.issueTask();
        assertThat(order(task, SOLD_OUT).status()).isEqualTo(409);
        authority.revoke(task.passportId());
        Reply reply = order(task, SOLD_OUT);
        for (int i = 0; i < 50 && reply.status() == 409; i++) {
            Thread.sleep(100);
            reply = order(task, SOLD_OUT);
        }
        expect(reply, 401, "passport-revoked");
    }

    // --- what it may do (403)

    @Test
    void promptInjectedTransferIsOutsideTheVisa() {
        expect(signed(authority.issueTask(), "POST", "/api/transfer", "{\"iban\":\"TR00\",\"amount\":9000}"), 403, "action-not-allowed");
    }

    @Test
    void visaMustNameThisHost() {
        expect(order(authority.issueTask(c -> at(c, "kya", "visa").put("hosts", List.of("other.example.com"))), CABLES),
                403, "host-not-allowed");
    }

    @Test
    void endpointWithoutActionIsClosedToAgents() {
        expect(signed(authority.issueTask(), "GET", "/api/about", null), 403, "action-not-mapped");
    }

    @Test
    void subTaskNeedsItsParentsPassport() {
        DevTask parent = authority.issueTask();
        DevTask child = authority.issueTask(c -> at(c, "kya").put("parent", parent.passportId()));
        expect(order(child, CABLES), 401, "delegation-invalid");
        Map<String, String> headers = child.sign("POST", HOST, "/api/orders", CABLES);
        headers.put("KYA-Parent-Passports", parent.passport());
        assertThat(send("POST", "/api/orders", CABLES, headers).status()).isEqualTo(201);
    }

    @Test
    void lowTrustMeansApprovalForChangesButNotForReading() throws Exception {
        DevTask task = authority.issueTask();
        authority.requireStepUp(task.passportId());
        Reply reply = order(task, SOLD_OUT);
        for (int i = 0; i < 50 && reply.status() == 409; i++) {
            Thread.sleep(100);
            reply = order(task, SOLD_OUT);
        }
        expect(reply, 403, "approval-required");
        assertThat(signed(task, "GET", "/api/products", null).status()).isEqualTo(200);
    }

    @Test
    void amountMustBeUsable() {
        expect(order(authority.issueTask(), "{\"item\":\"usb-c-cable\",\"qty\":2,\"amount\":-180}"), 403, "amount-invalid");
        expect(order(authority.issueTask(), "{\"item\":\"usb-c-cable\",\"qty\":2}"), 403, "amount-unknown");
        expect(order(authority.issueTask(), "{\"item\":\"usb-c-cable\",\"qty\":2,\"amount\":1e999999999}"), 403, "amount-invalid");
        // Claiming a low price to stay under the limit does not work either.
        assertThat(order(authority.issueTask(), "{\"item\":\"usb-c-hub-7\",\"qty\":1,\"amount\":1}").status()).isEqualTo(422);
        DevTask euro = authority.issueTask(c -> at(c, "kya", "visa").put("actions",
                List.of(map("name", "order.create", "per_request", map("value", 500, "currency", "EUR")))));
        expect(order(euro, CABLES), 403, "currency-mismatch");
    }

    // --- approvals and budget

    @Test
    void largePurchaseNeedsApprovalOfExactlyThisRequest() {
        DevTask task = authority.issueTask();
        Reply refused = order(task, HUB);
        expect(refused, 403, "approval-required");
        assertThat(refused.json().path("reason").asString()).isEqualTo("amount 450 TRY exceeds approval threshold 300 TRY");
        String grant = authority.approve(task.passportId(), refused.json().path("request_digest").asString());

        String other = "{\"item\":\"usb-c-cable\",\"qty\":5,\"amount\":450}";
        expect(withGrant(task, other, grant), 403, "approval-invalid");
        expect(withGrant(authority.issueTask(), HUB, grant), 403, "approval-invalid");
        expect(withGrant(task, HUB, task.passport()), 403, "approval-invalid");

        assertThat(withGrant(task, HUB, grant).status()).isEqualTo(201);
        expect(withGrant(task, HUB, grant), 403, "approval-used");
    }

    Reply withGrant(DevTask task, String body, String grant) {
        Map<String, String> headers = task.sign("POST", HOST, "/api/orders", body);
        headers.put("KYA-Approval", grant);
        return send("POST", "/api/orders", body, headers);
    }

    @Test
    void totalBudgetIsEnforced() {
        DevTask task = authority.issueTask();
        for (int i = 0; i < 5; i++) {
            assertThat(order(task, CABLES).status()).isEqualTo(201);
        }
        Reply sixth = order(task, CABLES);
        expect(sixth, 403, "approval-required");
        assertThat(sixth.json().path("reason").asString()).isEqualTo("total 1080 TRY exceeds the total limit 1000 TRY");
    }

    @Test
    void parallelOrdersCannotOverspend() throws Exception {
        DevTask task = authority.issueTask();
        List<Integer> statuses = inParallel(20, () -> order(task, CABLES).status());
        assertThat(statuses.stream().filter(s -> s == 201)).hasSize(5);
    }

    @Test
    void failedOrdersCostNothing() {
        DevTask task = authority.issueTask();
        for (int i = 0; i < 10; i++) {
            assertThat(order(task, SOLD_OUT).status()).isEqualTo(409);
        }
        assertThat(order(task, CABLES).status()).isEqualTo(201);
    }

    @Test
    void failedOrderGivesTheApprovalBack() {
        DevTask task = authority.issueTask(c -> at(c, "kya", "visa").put("actions",
                List.of(map("name", "order.create", "approval_above", money(100)))));
        String grant = authority.approve(task.passportId(), order(task, SOLD_OUT).json().path("request_digest").asString());
        assertThat(withGrant(task, SOLD_OUT, grant).status()).isEqualTo(409);
        assertThat(withGrant(task, SOLD_OUT, grant).status()).isEqualTo(409);
    }

    @Test
    void oversizedBodyIsRefused() {
        expect(order(authority.issueTask(), "x".repeat(20_000)), 413, "body-too-large");
    }

    static <T> List<T> inParallel(int count, Callable<T> call) throws Exception {
        try (var pool = Executors.newFixedThreadPool(count)) {
            List<T> results = new ArrayList<>();
            for (var future : pool.invokeAll(java.util.Collections.nCopies(count, call))) {
                results.add(future.get());
            }
            return results;
        }
    }
}
