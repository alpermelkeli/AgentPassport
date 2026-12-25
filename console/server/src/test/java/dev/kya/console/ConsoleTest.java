package dev.kya.console;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.not;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.oidcLogin;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import dev.kya.devkit.DevPlatform;
import dev.kya.verifier.SignedRequest;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.request.RequestPostProcessor;
import tools.jackson.databind.json.JsonMapper;

@SpringBootTest
@AutoConfigureMockMvc
class ConsoleTest {

    static final String TOKEN = "test-token";
    static final String HUB = "{\"item\":\"usb-c-hub-7\",\"qty\":1,\"amount\":450}";
    static final JsonMapper JSON = JsonMapper.builder().build();
    static final DevPlatform platform = start();

    @Autowired
    MockMvc mvc;
    @Autowired
    Approvals approvals;

    final String task = DevPlatform.passportId(platform.launch("alper@cs.example.edu", null));

    static DevPlatform start() {
        try {
            return new DevPlatform(0, TOKEN, "http://127.0.0.1:8090");
        } catch (java.io.IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        registry.add("console.platform-url", platform::url);
        registry.add("console.service-token", () -> TOKEN);
        registry.add("spring.security.oauth2.client.provider.sso.issuer-uri", () -> platform.url() + "/idp");
    }

    @AfterAll
    static void stop() {
        platform.close();
    }

    @AfterEach
    void resetClock() {
        approvals.clock = Clock.systemUTC();
    }

    static RequestPostProcessor as(String sub, String idp, String... groups) {
        return oidcLogin().idToken(t -> t.issuer(idp).subject(sub).claim("name", sub).claim("groups", List.of(groups)));
    }

    static RequestPostProcessor alper() {
        return as("alper@cs.example.edu", platform.url() + "/idp", "hacettepe-cs/design-team");
    }

    static RequestPostProcessor mete() {
        return as("mete@cs.example.edu", platform.url() + "/idp", "hacettepe-cs/design-team");
    }

    static RequestPostProcessor operator() {
        return as("operator@cs.example.edu", platform.url() + "/idp", "kya-operators");
    }

    ResultActions open(String passport, String shown, String digestOf) throws Exception {
        String digest = new SignedRequest("POST", "shop.example.com", "/api/orders", null, Map.of(), digestOf.getBytes(StandardCharsets.UTF_8)).digest();
        Map<String, Object> body = new HashMap<>(Map.of("passport", passport, "method", "POST", "host", "shop.example.com", "target", "/api/orders",
                "body", shown.getBytes(StandardCharsets.UTF_8), "reason", "amount 450 TRY exceeds approval threshold 300 TRY",
                "request_digest", digest, "justification", "best price per port"));
        return mvc.perform(internal(post("/internal/v1/approvals")).contentType(MediaType.APPLICATION_JSON).content(JSON.writeValueAsString(body)));
    }

    String openHub() throws Exception {
        String json = open(task, HUB, HUB).andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        return JSON.readTree(json).path("approval_id").asString();
    }

    static MockHttpServletRequestBuilder internal(MockHttpServletRequestBuilder request) {
        return request.header("Authorization", "Bearer " + TOKEN);
    }

    ResultActions decide(RequestPostProcessor person, String id, boolean approve) throws Exception {
        return mvc.perform(post("/api/approvals/{id}/decision", id).with(person).with(csrf()).contentType(MediaType.APPLICATION_JSON)
                .content("{\"approve\":" + approve + ",\"note\":\" 4 ports are enough \"}"));
    }

    ResultActions grant() throws Exception {
        String digest = new SignedRequest("POST", "shop.example.com", "/api/orders", null, Map.of(), HUB.getBytes(StandardCharsets.UTF_8)).digest();
        return mvc.perform(internal(get("/internal/v1/grants")).param("passport", task).param("request_digest", digest));
    }

    @Test
    void principalApprovesAndTheProxyGetsTheGrant() throws Exception {
        String id = openHub();
        grant().andExpect(status().isNotFound());
        mvc.perform(get("/api/approvals").with(alper())).andExpect(jsonPath("$[0].id").value(id))
                .andExpect(jsonPath("$[0].fields.amount").value(450)).andExpect(jsonPath("$[0].justification").value("best price per port"));
        decide(alper(), id, true).andExpect(status().isOk()).andExpect(jsonPath("$.status").value("approved"))
                .andExpect(content().string(not(containsString("grant"))));
        grant().andExpect(status().isOk());
        decide(alper(), id, false).andExpect(status().isConflict());
    }

    @Test
    void agentLearnsTheRejectionAndTheNote() throws Exception {
        String id = openHub();
        decide(alper(), id, false).andExpect(status().isOk());
        mvc.perform(internal(get("/internal/v1/approvals/{id}", id)).param("passport", task))
                .andExpect(jsonPath("$.status").value("rejected")).andExpect(jsonPath("$.note").value("4 ports are enough"));
        mvc.perform(internal(get("/internal/v1/approvals/{id}", id)).param("passport", "pp_other")).andExpect(status().isNotFound());
        grant().andExpect(status().isNotFound());
    }

    @Test
    void onlyThePrincipalSeesAndDecides() throws Exception {
        String id = openHub();
        RequestPostProcessor sameNameElsewhere = as("alper@cs.example.edu", "https://other-idp.example", "hacettepe-cs/design-team");
        for (RequestPostProcessor other : List.of(mete(), operator(), sameNameElsewhere)) {
            decide(other, id, true).andExpect(status().isNotFound());
            mvc.perform(get("/api/approvals").with(other)).andExpect(jsonPath("$", hasSize(0)));
        }
    }

    @Test
    void whatIsShownIsWhatIsApproved() throws Exception {
        open(task, HUB, HUB.replace("450", "9000")).andExpect(status().isUnprocessableContent());
        open("pp_unknown", HUB, HUB).andExpect(status().isUnprocessableContent());
        String twoAmounts = "{\"amount\":1,\"amount\":450}";
        open(task, twoAmounts, twoAmounts).andExpect(status().isOk());
        mvc.perform(get("/api/approvals").with(alper())).andExpect(jsonPath("$[0].fields").isEmpty())
                .andExpect(jsonPath("$[0].body").value(twoAmounts));
    }

    @Test
    void repeatedRequestsShareOneApprovalAndSpamIsLimited() throws Exception {
        assertThat(openHub()).isEqualTo(openHub());
        for (int i = 1; i < Approvals.MAX_PENDING; i++) {
            open(task, "{\"qty\":" + i + "}", "{\"qty\":" + i + "}").andExpect(status().isOk());
        }
        open(task, "{\"qty\":99}", "{\"qty\":99}").andExpect(status().isTooManyRequests());
    }

    @Test
    void approvalsAndGrantsExpire() throws Exception {
        String late = openHub();
        approvals.clock = Clock.offset(Clock.systemUTC(), Approvals.TIME_TO_DECIDE.plusSeconds(1));
        decide(alper(), late, true).andExpect(status().isConflict());
        approvals.clock = Clock.systemUTC();
        decide(alper(), openHub(), true).andExpect(status().isOk());
        approvals.clock = Clock.offset(Clock.systemUTC(), Approvals.GRANT_LIFETIME.plus(Duration.ofSeconds(1)));
        grant().andExpect(status().isNotFound());
    }

    @Test
    void peopleSeeAndRevokeOnlyTheirOwnAgents() throws Exception {
        mvc.perform(get("/api/agents").with(alper())).andExpect(content().string(containsString(task)));
        mvc.perform(get("/api/agents").with(mete())).andExpect(content().string(not(containsString(task))));
        mvc.perform(get("/api/agents").with(operator())).andExpect(content().string(containsString(task)));
        mvc.perform(post("/api/agents/{id}/revoke", task).with(mete()).with(csrf())).andExpect(status().isNotFound());
        mvc.perform(post("/api/agents/{id}/revoke", task).with(alper()).with(csrf())).andExpect(status().isOk());
        mvc.perform(get("/api/agents").with(alper())).andExpect(jsonPath("$[0].status").value("revoked"));
        open(task, HUB, HUB).andExpect(status().isUnprocessableContent());
    }

    @Test
    void ledgerHidesOtherPeoplesEntriesButKeepsTheChain() throws Exception {
        String json = mvc.perform(get("/api/audit").with(mete())).andExpect(content().string(not(containsString("alper"))))
                .andReturn().getResponse().getContentAsString();
        assertThat(JSON.readTree(json).path("items").valueStream().allMatch(i -> i.path("hash").asString().length() == 64)).isTrue();
        mvc.perform(get("/api/audit").with(alper())).andExpect(content().string(containsString(task)));
        mvc.perform(get("/api/operator").with(alper())).andExpect(status().isForbidden());
        mvc.perform(get("/api/operator").with(operator())).andExpect(jsonPath("$.policies[0].name").value("students-shopping"));
    }

    @Test
    void doorsAreClosed() throws Exception {
        String id = openHub();
        mvc.perform(get("/api/me")).andExpect(status().isUnauthorized());
        mvc.perform(post("/api/approvals/{id}/decision", id).with(alper()).contentType(MediaType.APPLICATION_JSON).content("{\"approve\":true}"))
                .andExpect(status().isForbidden()); // no CSRF token
        mvc.perform(get("/internal/v1/grants").with(alper()).param("passport", task).param("request_digest", "x")).andExpect(status().isUnauthorized());
        mvc.perform(internal(get("/api/me"))).andExpect(status().isUnauthorized());
        mvc.perform(get("/api/me").with(alper())).andExpect(header().string("Content-Security-Policy", containsString("frame-ancestors 'none'")));
    }
}
