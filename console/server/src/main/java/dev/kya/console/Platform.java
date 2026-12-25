package dev.kya.console;

import java.math.BigDecimal;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;
import org.springframework.web.server.ResponseStatusException;
import tools.jackson.databind.JsonNode;

/** The console's view of the passport authority, the observer and the ledger. The only class that knows their API. */
@Component
class Platform {

    private final RestClient http;
    /** Everything read from the ledger so far; it is append-only, so only newer entries are fetched. */
    private final List<JsonNode> ledger = new ArrayList<>();

    Platform(ConsoleProperties properties) {
        JdkClientHttpRequestFactory factory = new JdkClientHttpRequestFactory();
        factory.setReadTimeout(Duration.ofSeconds(5));
        http = RestClient.builder().requestFactory(factory).baseUrl(properties.platformUrl())
                .defaultHeader("Authorization", "Bearer " + properties.serviceToken()).build();
    }

    JsonNode passports() {
        return get("/v1/passports");
    }

    /** Null if there is no such passport. */
    JsonNode passport(String id) {
        return passports().valueStream().filter(p -> p.path("claims").path("jti").asString("").equals(id)).findAny().orElse(null);
    }

    JsonNode get(String path) {
        return call(() -> http.get().uri(path).retrieve().body(JsonNode.class));
    }

    void revoke(String passportId, String by) {
        post("/v1/passports/{id}:revoke", Map.of("by", by), passportId);
    }

    String grant(String approvalId, String passportId, String requestDigest) {
        return post("/v1/approvals", Map.of("approval_id", approvalId, "passport", passportId, "request_digest", requestDigest))
                .path("grant").asString();
    }

    void record(String type, String passportId, Map<String, Object> details) {
        Map<String, Object> event = new HashMap<>(details);
        event.put("type", type);
        event.put("passport", passportId);
        post("/v1/ledger/events", event);
    }

    synchronized List<JsonNode> ledger() {
        get("/v1/ledger/entries?after=" + ledger.size()).forEach(ledger::add);
        return List.copyOf(ledger);
    }

    /** Money spent so far, by passport and action. */
    Map<String, Map<String, BigDecimal>> spending() {
        Map<String, Map<String, BigDecimal>> result = new HashMap<>();
        for (JsonNode item : ledger()) {
            JsonNode entry = item.path("entry");
            JsonNode details = entry.path("details");
            if (entry.path("type").asString("").equals("request.allowed") && details.path("settled").asBoolean(false) && details.has("amount")) {
                result.computeIfAbsent(entry.path("subject").path("passport").asString(""), key -> new HashMap<>())
                        .merge(details.path("action").asString(""), new BigDecimal(details.path("amount").asString()), BigDecimal::add);
            }
        }
        return result;
    }

    private JsonNode post(String path, Object body, Object... variables) {
        return call(() -> http.post().uri(path, variables).contentType(MediaType.APPLICATION_JSON).body(body).retrieve().body(JsonNode.class));
    }

    private static JsonNode call(java.util.function.Supplier<JsonNode> request) {
        try {
            return request.get();
        } catch (RestClientException e) {
            throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "the platform did not answer as expected", e);
        }
    }
}
