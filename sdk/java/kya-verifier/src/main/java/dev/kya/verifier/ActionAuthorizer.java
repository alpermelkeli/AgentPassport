package dev.kya.verifier;

import static dev.kya.verifier.KyaRejectedException.approvalRequired;
import static dev.kya.verifier.KyaRejectedException.forbidden;

import dev.kya.verifier.Passport.Limits;
import dev.kya.verifier.RequestVerifier.Verified;
import java.math.BigDecimal;
import java.time.Clock;
import java.util.HashMap;
import java.util.Map;

/**
 * Answers "may this agent do this, for this amount?" (checklist item 7).
 * Outside the visa is a hard no; over a limit asks for the principal's approval.
 *
 * <p>Spending and used approvals are kept in memory, so they are per process and start again after a restart.
 */
public final class ActionAuthorizer {

    /** Money set aside while the request runs. Call exactly one of the two methods when it ends. */
    public final class Reservation {
        private final String spendingKey;
        private final BigDecimal amount;
        private final String approvalId;
        private boolean open = true;

        private Reservation(String spendingKey, BigDecimal amount, String approvalId) {
            this.spendingKey = spendingKey;
            this.amount = amount;
            this.approvalId = approvalId;
        }

        public void commit() {
            open = false;
        }

        /** The service did not carry out the action: give the money and the approval back. */
        public void release() {
            synchronized (ActionAuthorizer.this) {
                if (!open) {
                    return;
                }
                open = false;
                if (amount != null) {
                    spending.computeIfPresent(spendingKey, (key, s) -> new Spending(s.total().subtract(amount), s.expiresAt()));
                }
                if (approvalId != null) {
                    usedApprovals.remove(approvalId);
                }
            }
        }
    }

    private record Spending(BigDecimal total, long expiresAt) { }

    private record Approval(String id, long expiresAt) { }

    private final AuthorityClient authority;
    private final String audience;
    private final Clock clock;
    private final Map<String, Spending> spending = new HashMap<>();
    private final Map<String, Long> usedApprovals = new HashMap<>();

    public ActionAuthorizer(AuthorityClient authority, String audience, Clock clock) {
        this.authority = authority;
        this.audience = audience;
        this.clock = clock;
    }

    /**
     * @param amount what the action costs, or null if it has no amount
     * @param serviceLimit the service's own threshold for asking the principal, or null
     */
    public Reservation authorize(Verified request, String action, Money amount, Money serviceLimit) {
        Limits limits = request.passport().actions().get(action);
        if (limits == null) {
            throw forbidden("action-not-allowed", "the visa does not include " + action);
        }
        if (amount == null && !(limits.unlimited() && serviceLimit == null)) {
            throw forbidden("amount-unknown", "the visa limits " + action + " but the request has no amount");
        }
        if (amount != null && amount.value().signum() < 0) {
            throw forbidden("amount-invalid", "the amount is negative");
        }
        String key = request.passport().id() + " " + action;
        synchronized (this) {
            long now = clock.instant().getEpochSecond();
            spending.values().removeIf(s -> s.expiresAt() < now);
            usedApprovals.values().removeIf(expiry -> expiry < now);

            BigDecimal total = null;
            String reason = null;
            if (amount != null) {
                BigDecimal spent = spending.containsKey(key) ? spending.get(key).total() : BigDecimal.ZERO;
                total = spent.add(amount.value());
                reason = overLimit(limits, amount, total);
                if (reason == null && exceeds(amount.value(), serviceLimit, amount.currency())) {
                    reason = "this service asks for approval above " + serviceLimit;
                }
            }
            if (reason == null && request.changesState() && authority.needsStepUp(request.passport().id())) {
                reason = "the agent's trust score is low, so every change needs approval";
            }
            String approvalId = null;
            if (reason != null) {
                if (request.approval() == null) {
                    throw approvalRequired(reason, request.requestDigest());
                }
                Approval approval = readApproval(request, now);
                if (usedApprovals.putIfAbsent(approval.id(), approval.expiresAt()) != null) {
                    throw forbidden("approval-used", "this approval was already used");
                }
                approvalId = approval.id();
            }
            if (amount != null) {
                spending.put(key, new Spending(total, request.passport().expiresAt()));
            }
            return new Reservation(key, amount == null ? null : amount.value(), approvalId);
        }
    }

    private static String overLimit(Limits limits, Money amount, BigDecimal total) {
        if (exceeds(amount.value(), limits.perRequest(), amount.currency())) {
            return "amount " + amount + " exceeds the per-request limit " + limits.perRequest();
        }
        if (exceeds(total, limits.total(), amount.currency())) {
            return "total " + new Money(total, amount.currency()) + " exceeds the total limit " + limits.total();
        }
        if (exceeds(amount.value(), limits.approvalAbove(), amount.currency())) {
            return "amount " + amount + " exceeds approval threshold " + limits.approvalAbove();
        }
        return null;
    }

    private static boolean exceeds(BigDecimal value, Money limit, String currency) {
        if (limit == null) {
            return false;
        }
        if (!limit.currency().equals(currency)) {
            throw forbidden("currency-mismatch", "the visa's limit is in " + limit.currency() + ", not " + currency);
        }
        return value.compareTo(limit.value()) > 0;
    }

    private Approval readApproval(Verified request, long now) {
        try {
            Jws jws = Jws.verify(request.approval(), authority::key);
            if ("kya-approval+jwt".equals(jws.type())
                    && authority.issuer().equals(jws.text("iss"))
                    && RequestVerifier.audienceMatches(jws.claims().path("aud"), audience)
                    && request.passport().id().equals(jws.text("passport"))
                    && request.requestDigest().equals(jws.text("request_digest"))
                    && now < jws.time("exp")) {
                return new Approval(jws.text("jti"), jws.time("exp"));
            }
        } catch (IllegalArgumentException e) {
            // Same answer as a grant for another request.
        }
        throw forbidden("approval-invalid", "the approval is expired or was given for a different request");
    }
}
