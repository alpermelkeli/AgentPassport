package dev.kya.verifier;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.kya.devkit.DevAuthority;
import java.time.Clock;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** The v0.3 signature profile covers @path but not @query, so a changed query goes unnoticed unless we insist. */
class SignedQueryTest {

    @Test
    void changedQueryIsOnlyNoticedWhenRequired() throws Exception {
        try (DevAuthority dev = new DevAuthority(0);
             AuthorityClient client = new AuthorityClient(dev.issuer(), Duration.ofSeconds(30), Duration.ofSeconds(60), Clock.systemUTC())) {
            Map<String, String> headers = new HashMap<>();
            dev.issueTask().sign("GET", "shop.example.com", "/api/products?q=cable", null)
                    .forEach((k, v) -> headers.put(k.toLowerCase(), v));
            SignedRequest changed = new SignedRequest("GET", "shop.example.com", "/api/products", "q=changed", headers, new byte[0]);

            assertThatThrownBy(() -> new RequestVerifier(client, "shop.example.com", true, Clock.systemUTC()).verify(changed))
                    .hasMessageContaining("@query");
            assertThat(new RequestVerifier(client, "shop.example.com", false, Clock.systemUTC()).verify(changed)).isNotNull();
        }
    }
}
