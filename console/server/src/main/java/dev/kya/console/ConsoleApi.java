package dev.kya.console;

import dev.kya.console.Approvals.Approval;
import java.math.BigDecimal;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** What the web app reads and does. People see their own agents; operators see all of them. */
@RestController
@RequestMapping("/api")
class ConsoleApi {

    private static final int AUDIT_WINDOW = 1000;
    private static final JsonMapper STRICT = JsonMapper.builder().enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION).build();

    record Decision(boolean approve, String note) { }

    private final Platform platform;
    private final Approvals approvals;
    private final ConsoleProperties properties;

    ConsoleApi(Platform platform, Approvals approvals, ConsoleProperties properties) {
        this.platform = platform;
        this.approvals = approvals;
        this.properties = properties;
    }

    @GetMapping("/me")
    Person me(@AuthenticationPrincipal OidcUser user) {
        return Person.of(user, properties);
    }

    @GetMapping("/agents")
    List<Map<String, Object>> agents(@AuthenticationPrincipal OidcUser user) {
        Person person = Person.of(user, properties);
        Map<String, Map<String, BigDecimal>> spending = platform.spending();
        List<Map<String, Object>> result = new ArrayList<>();
        for (JsonNode p : platform.passports()) {
            JsonNode claims = p.path("claims");
            JsonNode principal = claims.path("kya").path("principal");
            if (!person.operator() && !person.is(principal)) {
                continue;
            }
            String id = claims.path("jti").asString();
            Map<String, Object> agent = new LinkedHashMap<>();
            agent.put("passport", id);
            agent.put("agentId", claims.path("sub"));
            agent.put("expires", claims.path("exp"));
            agent.put("task", claims.path("kya").path("task"));
            agent.put("principal", principal.path("sub"));
            agent.put("mine", person.is(principal));
            agent.put("visa", claims.path("kya").path("visa"));
            agent.put("status", p.path("status"));
            agent.put("score", p.path("score"));
            agent.put("scores", p.path("scores"));
            agent.put("spent", spending.getOrDefault(id, Map.of()));
            result.add(agent);
        }
        return result.reversed();
    }

    @PostMapping("/agents/{passport}/revoke")
    void revoke(@AuthenticationPrincipal OidcUser user, @PathVariable String passport) {
        Person person = Person.of(user, properties);
        JsonNode found = platform.passport(passport);
        if (found == null || !person.operator() && !person.is(found.path("claims").path("kya").path("principal"))) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        }
        platform.revoke(passport, person.sub());
    }

    @GetMapping("/approvals")
    List<Map<String, Object>> approvals(@AuthenticationPrincipal OidcUser user) {
        return approvals.of(Person.of(user, properties)).stream().map(ConsoleApi::view).toList();
    }

    @PostMapping("/approvals/{id}/decision")
    Map<String, Object> decide(@AuthenticationPrincipal OidcUser user, @PathVariable String id, @RequestBody Decision decision) {
        return view(approvals.decide(Person.of(user, properties), id, decision.approve(), decision.note()));
    }

    /** The grant itself never goes to the browser. */
    private static Map<String, Object> view(Approval a) {
        Map<String, Object> view = new LinkedHashMap<>();
        view.put("id", a.id());
        view.put("task", a.task());
        view.put("status", a.status().name().toLowerCase());
        view.put("created", a.created().toString());
        view.put("expires", a.expires().toString());
        view.put("method", a.request().method());
        view.put("host", a.request().host());
        view.put("target", a.request().target());
        view.put("reason", a.request().reason());
        view.put("body", text(a.request().body()));
        view.put("fields", fields(a.request().body()));
        view.put("justification", a.request().justification());
        view.put("note", a.note());
        return view;
    }

    /** Null if the body is not text, so that the page can say so instead of showing something else. */
    private static String text(byte[] body) {
        try {
            return StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(body)).toString();
        } catch (CharacterCodingException e) {
            return null;
        }
    }

    /** The body as a table, or null if it is not a JSON object with unambiguous names. */
    private static JsonNode fields(byte[] body) {
        try {
            JsonNode json = STRICT.readTree(body);
            return json.isObject() ? json : null;
        } catch (JacksonException e) {
            return null;
        }
    }

    /**
     * The newest part of the ledger. Entries about other people are reduced to their hashes: the browser can still
     * check that the chain is unbroken, without this person learning what others do.
     */
    @GetMapping("/audit")
    Map<String, Object> audit(@AuthenticationPrincipal OidcUser user) {
        Person person = Person.of(user, properties);
        // The checkpoint first: the entries read after it then include the one it names.
        JsonNode checkpoint = platform.get("/v1/ledger/checkpoint").path("checkpoint");
        List<JsonNode> all = platform.ledger();
        int from = Math.max(0, all.size() - AUDIT_WINDOW);
        List<Map<String, Object>> items = new ArrayList<>();
        for (int i = from; i < all.size(); i++) {
            JsonNode item = all.get(i);
            Map<String, Object> view = new LinkedHashMap<>();
            view.put("seq", i + 1);
            view.put("prev", item.path("prev"));
            view.put("hash", item.path("hash"));
            view.put("entry", person.operator() || person.is(item.path("entry").path("subject")) ? item.path("entry") : null);
            items.add(view);
        }
        return Map.of("items", items, "checkpoint", checkpoint, "keys", platform.get("/.well-known/jwks.json").path("keys"));
    }

    @GetMapping("/operator")
    Map<String, Object> operator(@AuthenticationPrincipal OidcUser user) {
        if (!Person.of(user, properties).operator()) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN);
        }
        return Map.of("policies", platform.get("/v1/policies"), "gateways", platform.get("/v1/gateways"));
    }
}
