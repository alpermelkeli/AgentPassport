package dev.kya.verifier;

import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import tools.jackson.databind.JsonNode;

/** The passport claims a relying party uses. */
public record Passport(String id, String agentId, String principal, long expiresAt, String parent,
                       Set<String> hosts, Map<String, Limits> actions, Crypto.TaskKey taskKey) {

    /** Each limit is null when the visa does not set it. */
    public record Limits(Money perRequest, Money total, Money approvalAbove) {
        boolean unlimited() {
            return perRequest == null && total == null && approvalAbove == null;
        }

        boolean within(Limits outer) {
            return Money.within(perRequest, outer.perRequest) && Money.within(total, outer.total)
                    && Money.within(approvalAbove, outer.approvalAbove);
        }
    }

    /** A sub-task may never have more rights than the task that started it (attenuation). */
    boolean isAttenuationOf(Passport other) {
        return principal.equals(other.principal) && expiresAt <= other.expiresAt && other.hosts.containsAll(hosts)
                && actions.entrySet().stream().allMatch(action -> other.actions.containsKey(action.getKey())
                        && action.getValue().within(other.actions.get(action.getKey())));
    }

    static Passport from(Jws jws) {
        JsonNode kya = jws.claims().path("kya");
        JsonNode visa = kya.path("visa");
        String principal = kya.path("principal").path("sub").asString("");
        if (principal.isEmpty() || !visa.path("hosts").isArray() || !visa.path("actions").isArray()) {
            throw new IllegalArgumentException("incomplete passport");
        }
        Set<String> hosts = new HashSet<>();
        visa.path("hosts").forEach(host -> hosts.add(host.asString("")));
        Map<String, Limits> actions = new HashMap<>();
        for (JsonNode action : visa.path("actions")) {
            Limits limits = new Limits(Money.from(action.path("per_request")), Money.from(action.path("total")),
                    Money.from(action.path("approval_above")));
            if (actions.put(action.path("name").asString(""), limits) != null) {
                throw new IllegalArgumentException("action listed twice in visa");
            }
        }
        JsonNode parent = kya.path("parent");
        return new Passport(jws.text("jti"), jws.text("sub"), principal, jws.time("exp"),
                parent.isMissingNode() || parent.isNull() ? null : parent.asString(""),
                Set.copyOf(hosts), Map.copyOf(actions), Crypto.ed25519Key(jws.claims().path("cnf").path("jwk")));
    }
}
