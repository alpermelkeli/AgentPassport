package dev.kya.console;

import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import tools.jackson.databind.JsonNode;

/** Who is signed in. A person is the provider and the subject together: another provider could reuse the subject. */
record Person(String idp, String sub, String name, boolean operator) {

    static Person of(OidcUser user, ConsoleProperties properties) {
        var groups = user.getClaimAsStringList("groups");
        return new Person(user.getIssuer().toString(), user.getSubject(), user.getFullName(),
                groups != null && groups.contains(properties.operatorGroup()));
    }

    /** @param principal an object with {@code idp} and either {@code sub} (passport) or {@code principal} (ledger) */
    boolean is(JsonNode principal) {
        String subject = principal.path("sub").asString(principal.path("principal").asString(""));
        return idp.equals(principal.path("idp").asString("")) && sub.equals(subject);
    }
}
