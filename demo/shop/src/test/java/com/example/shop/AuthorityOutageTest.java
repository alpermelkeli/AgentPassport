package com.example.shop;

import static org.assertj.core.api.Assertions.assertThat;

import dev.kya.devkit.DevAuthority;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;

/** The configured authority is not running, and only verified agents are accepted. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = {"kya.issuer=http://127.0.0.1:1", "kya.mode=required"})
class AuthorityOutageTest {

    @Value("${local.server.port}")
    int port;

    @Test
    void refusesInsteadOfGuessing() throws Exception {
        System.setProperty("jdk.httpclient.allowRestrictedHeaders", "host");
        try (DevAuthority other = new DevAuthority(0)) {
            Map<String, String> headers = other.issueTask().sign("GET", "shop.example.com", "/api/products", null);
            headers.put("Signature-Agent", "\"http://127.0.0.1:1\"");
            assertThat(get(headers)).isEqualTo(503);
            assertThat(get(Map.of())).isEqualTo(401);
        }
    }

    private int get(Map<String, String> headers) throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/api/products"))
                .header("Host", "shop.example.com");
        headers.forEach(request::header);
        return HttpClient.newHttpClient().send(request.build(), HttpResponse.BodyHandlers.discarding()).statusCode();
    }
}
