package dev.kya.spring;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.event.EventListener;
import tools.jackson.databind.json.JsonMapper;

/** Sends decisions to the platform in the background. Requests never wait for it; events are dropped if it is down. */
final class KyaEventReporter implements AutoCloseable {

    private static final Logger log = LoggerFactory.getLogger(KyaEventReporter.class);
    private static final JsonMapper JSON = JsonMapper.builder().build();

    private final URI url;
    private final String token;
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2)).build();
    private final ThreadPoolExecutor sender = new ThreadPoolExecutor(1, 1, 0, TimeUnit.SECONDS, new ArrayBlockingQueue<>(1000),
            Thread.ofPlatform().daemon().name("kya-events").factory(),
            (task, pool) -> log.warn("event queue is full, dropping an event"));

    KyaEventReporter(String url, String token) {
        this.url = URI.create(url);
        this.token = token;
    }

    @EventListener
    void report(KyaDecisionEvent e) {
        Map<String, Object> json = new LinkedHashMap<>();
        json.put("type", e.allowed() ? "request.allowed" : "request.denied");
        json.put("code", e.code());
        json.put("passport", e.passportId());
        json.put("agent", e.agentId());
        json.put("method", e.method());
        json.put("host", e.host());
        json.put("path", e.path());
        json.put("action", e.action());
        json.put("amount", e.amount());
        json.put("currency", e.currency());
        json.put("status", e.status());
        json.put("settled", e.settled());
        json.values().removeIf(java.util.Objects::isNull);
        sender.execute(() -> send(JSON.writeValueAsString(json)));
    }

    private void send(String json) {
        try {
            HttpRequest.Builder request = HttpRequest.newBuilder(url).timeout(Duration.ofSeconds(3))
                    .header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString(json));
            if (token != null) {
                request.header("Authorization", "Bearer " + token);
            }
            int status = http.send(request.build(), HttpResponse.BodyHandlers.discarding()).statusCode();
            if (status >= 300) {
                log.warn("the event endpoint answered {}", status);
            }
        } catch (Exception e) {
            log.warn("could not report an event: {}", e.toString());
        }
    }

    @Override
    public void close() {
        sender.shutdownNow();
        http.shutdownNow();
    }
}
