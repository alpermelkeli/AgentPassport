package dev.kya.verifier;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.HashMap;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;
import tools.jackson.databind.JsonNode;

/** The same file is run by the Go verifier, so the two implementations cannot drift apart. */
class SharedVectorsTest {

    @TestFactory
    Stream<DynamicTest> decisionsMatch() {
        JsonNode file = Jws.JSON.readTree(Path.of("../../../testvectors/verification.json"));
        return file.path("cases").valueStream()
                .map(c -> DynamicTest.dynamicTest(c.path("name").asString(), () -> check(file, c)));
    }

    private void check(JsonNode file, JsonNode c) {
        Clock clock = Clock.fixed(Instant.ofEpochSecond(file.path("now").asLong()), ZoneOffset.UTC);
        String audience = file.path("audience").asString();
        AuthorityClient.Source source = path -> path.endsWith("jwks.json") ? file.path("jwks").toString() : file.path("revocations").asString();
        JsonNode r = c.path("request");
        Map<String, String> headers = new HashMap<>();
        r.path("headers").propertyStream().forEach(h -> headers.put(h.getKey(), h.getValue().asString()));
        SignedRequest request = new SignedRequest(r.path("method").asString(), r.path("authority").asString(), r.path("path").asString(),
                r.path("query").isNull() ? null : r.path("query").asString(), headers, r.path("body").asString().getBytes(StandardCharsets.UTF_8));
        assertThat(request.digest()).isEqualTo(c.path("request_digest").asString());

        String decision;
        try (AuthorityClient client = new AuthorityClient(file.path("issuer").asString(), Duration.ofSeconds(30), Duration.ofSeconds(60), clock, source)) {
            var verified = new RequestVerifier(client, audience, false, clock).verify(request);
            new ActionAuthorizer(client, audience, clock).authorize(verified, c.path("action").asString(), amount(c), null);
            decision = "200 allowed";
        } catch (KyaRejectedException e) {
            decision = e.status() + " " + e.code();
        }
        assertThat(decision).isEqualTo(c.path("expect").path("status").asInt() + " " + c.path("expect").path("code").asString());
    }

    private static Money amount(JsonNode c) {
        if (c.path("amount").isNull()) {
            return null;
        }
        try {
            return Money.parse(c.path("amount").asString(), c.path("currency").asString());
        } catch (IllegalArgumentException e) {
            throw KyaRejectedException.forbidden("amount-invalid", e.getMessage());
        }
    }
}
