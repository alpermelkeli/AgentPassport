package dev.kya.verifier;

import static org.assertj.core.api.Assertions.assertThat;

import dev.kya.devkit.DevAuthority;
import dev.kya.devkit.DevTask;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** The design target is a median below 2 ms with cached keys (NFR2). Measures the verifier, not HTTP. */
class VerificationLatencyTest {

    @Test
    void medianStaysBelowTarget() throws Exception {
        String body = "{\"item\":\"usb-c-cable\",\"qty\":2,\"amount\":180}";
        try (DevAuthority dev = new DevAuthority(0);
             AuthorityClient client = new AuthorityClient(dev.issuer(), Duration.ofSeconds(30), Duration.ofSeconds(60), Clock.systemUTC())) {
            RequestVerifier verifier = new RequestVerifier(client, "shop.example.com", false, Clock.systemUTC());
            DevTask task = dev.issueTask();
            List<SignedRequest> requests = new ArrayList<>();
            for (int i = 0; i < 6000; i++) {
                Map<String, String> headers = new HashMap<>();
                task.sign("POST", "shop.example.com", "/api/orders", body).forEach((k, v) -> headers.put(k.toLowerCase(), v));
                requests.add(new SignedRequest("POST", "shop.example.com", "/api/orders", null, headers,
                        body.getBytes(StandardCharsets.UTF_8)));
            }
            requests.subList(0, 3000).forEach(verifier::verify); // warm-up
            long[] nanos = requests.subList(3000, 6000).stream().mapToLong(request -> {
                long start = System.nanoTime();
                verifier.verify(request);
                return System.nanoTime() - start;
            }).toArray();
            Arrays.sort(nanos);
            System.out.printf("verification latency: p50 %.3f ms, p99 %.3f ms%n", nanos[1500] / 1e6, nanos[2970] / 1e6);
            assertThat(nanos[1500]).isLessThan(2_000_000);
        }
    }
}
