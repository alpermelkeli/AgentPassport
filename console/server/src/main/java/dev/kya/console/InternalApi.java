package dev.kya.console;

import dev.kya.console.Approvals.Approval;
import dev.kya.console.Approvals.Refused;
import java.util.HashMap;
import java.util.Map;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/** Called by the signing proxy and the runner with the service token, never by a browser. */
@RestController
@RequestMapping("/internal/v1")
class InternalApi {

    /** @param body the refused request's body, base64 */
    record OpenRequest(String passport, String method, String host, String target, byte[] body, String reason,
                       String request_digest, String justification) { }

    private final Approvals approvals;

    InternalApi(Approvals approvals) {
        this.approvals = approvals;
    }

    @PostMapping("/approvals")
    Map<String, Object> open(@RequestBody OpenRequest r) {
        Approval a = approvals.open(new Refused(r.passport(), r.method(), r.host(), r.target(), r.body() == null ? new byte[0] : r.body(),
                r.reason() == null ? "" : r.reason(), r.request_digest(), r.justification()));
        return Map.of("approval_id", a.id(), "expires_at", a.expires().toString());
    }

    @GetMapping("/approvals/{id}")
    Map<String, Object> status(@PathVariable String id, @RequestParam String passport) {
        Approval a = approvals.find(id, passport);
        Map<String, Object> result = new HashMap<>(Map.of("status", a.status().name().toLowerCase()));
        if (a.note() != null) {
            result.put("note", a.note());
        }
        return result;
    }

    @GetMapping("/grants")
    Map<String, Object> grant(@RequestParam String passport, @RequestParam("request_digest") String requestDigest) {
        return Map.of("grant", approvals.grant(passport, requestDigest));
    }
}
