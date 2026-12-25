package dev.kya.spring;

/**
 * Published once for every request with a passport, and sent to {@code kya.events-url} if that is set.
 *
 * @param allowed whether the verifier let the request through to the service
 * @param code "allowed" or the reason code of the rejection
 * @param passportId null if the passport could not be verified; the same goes for agentId
 * @param action null if the request was rejected before its action was known; the same goes for the amount
 * @param status the HTTP status the agent received
 * @param settled whether the service carried the action out, so that the amount counts as spent
 */
public record KyaDecisionEvent(boolean allowed, String code, String passportId, String agentId, String method, String host,
                               String path, String action, String amount, String currency, int status, boolean settled) { }
