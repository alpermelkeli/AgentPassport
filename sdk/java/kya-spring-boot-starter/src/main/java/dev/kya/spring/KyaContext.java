package dev.kya.spring;

import dev.kya.verifier.Passport;

/** Who is calling. Declare it as a controller parameter; for requests without a passport all values are null. */
public record KyaContext(String agentId, String principal, String passportId) {

    static KyaContext of(Passport passport) {
        return passport == null ? new KyaContext(null, null, null)
                : new KyaContext(passport.agentId(), passport.principal(), passport.id());
    }

    /** True if a verified agent sent the request, false for a normal client such as a browser. */
    public boolean isAgent() {
        return agentId != null;
    }
}
