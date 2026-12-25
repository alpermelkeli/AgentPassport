package dev.kya.verifier;

/** A request the verifier refuses to serve. Each cause has its own code and HTTP status. */
public final class KyaRejectedException extends RuntimeException {

    private final int status;
    private final String code;
    private final String requestDigest;

    private KyaRejectedException(int status, String code, String reason, String requestDigest) {
        super(reason);
        this.status = status;
        this.code = code;
        this.requestDigest = requestDigest;
    }

    /** 401: we do not know who sent this. */
    public static KyaRejectedException unauthenticated(String code, String reason) {
        return new KyaRejectedException(401, code, reason, null);
    }

    /** 403: we know who sent this, and it is outside the visa. */
    public static KyaRejectedException forbidden(String code, String reason) {
        return new KyaRejectedException(403, code, reason, null);
    }

    /** 403 with the digest the principal has to approve. */
    public static KyaRejectedException approvalRequired(String reason, String requestDigest) {
        return new KyaRejectedException(403, "approval-required", reason, requestDigest);
    }

    /** 503: we cannot decide right now, so we do not serve the request. */
    public static KyaRejectedException unavailable(String code, String reason) {
        return new KyaRejectedException(503, code, reason, null);
    }

    public static KyaRejectedException tooLarge(long limit) {
        return new KyaRejectedException(413, "body-too-large", "signed request bodies are limited to " + limit + " bytes", null);
    }

    public int status() {
        return status;
    }

    public String code() {
        return code;
    }

    /** Only set for {@code approval-required}. */
    public String requestDigest() {
        return requestDigest;
    }
}
