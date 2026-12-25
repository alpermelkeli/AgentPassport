package dev.kya.spring;

import dev.kya.verifier.ActionAuthorizer.Reservation;
import dev.kya.verifier.KyaRejectedException;
import dev.kya.verifier.Money;
import dev.kya.verifier.Passport;
import dev.kya.verifier.RequestVerifier;
import dev.kya.verifier.RequestVerifier.Verified;
import dev.kya.verifier.SignedRequest;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ReadListener;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletInputStream;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.stream.Collectors;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.web.filter.OncePerRequestFilter;
import tools.jackson.databind.json.JsonMapper;

/** Verifies the sender before anything else sees the request, and settles the reservation afterwards. */
final class KyaFilter extends OncePerRequestFilter {

    static final String VERIFIED = KyaFilter.class.getName() + ".verified";
    static final String RESERVATION = KyaFilter.class.getName() + ".reservation";
    static final String ACTION = KyaFilter.class.getName() + ".action";
    static final String AMOUNT = KyaFilter.class.getName() + ".amount";
    private static final String REJECTION = KyaFilter.class.getName() + ".rejection";
    private static final Logger log = LoggerFactory.getLogger(KyaFilter.class);
    private static final JsonMapper JSON = JsonMapper.builder().build();

    private final RequestVerifier verifier;
    private final KyaProperties properties;
    private final ApplicationEventPublisher events;

    KyaFilter(RequestVerifier verifier, KyaProperties properties, ApplicationEventPublisher events) {
        this.verifier = verifier;
        this.properties = properties;
        this.events = events;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        if (request.getHeader("KYA-Passport") == null && request.getHeader("KYA-Approval") == null) {
            if (properties.mode() == KyaProperties.Mode.REQUIRED) {
                reject(request, response, KyaRejectedException.unauthenticated("passport-required",
                        "this service only accepts verified agents"));
            } else {
                chain.doFilter(request, response);
            }
            return;
        }

        boolean completed = false;
        try {
            byte[] body = readBody(request);
            Verified verified = verifier.verify(toSignedRequest(request, body));
            request.setAttribute(VERIFIED, verified);
            chain.doFilter(new BufferedBodyRequest(request, body), response);
            completed = response.getStatus() < 400;
        } catch (KyaRejectedException e) {
            reject(request, response, e);
        } finally {
            if (request.getAttribute(RESERVATION) instanceof Reservation reservation) {
                if (completed) {
                    reservation.commit();
                } else {
                    reservation.release();
                }
            }
            publish(request, response.getStatus(), completed);
        }
    }

    /** Writes the RFC 9457 problem document. */
    static void reject(HttpServletRequest request, HttpServletResponse response, KyaRejectedException e) throws IOException {
        request.setAttribute(REJECTION, e.code());
        Map<String, Object> problem = new LinkedHashMap<>();
        problem.put("type", "https://kya.dev/problems/" + e.code());
        problem.put("title", e.requestDigest() != null ? "Principal approval required" : "Agent request rejected");
        problem.put("status", e.status());
        problem.put("reason", e.getMessage());
        if (e.requestDigest() != null) {
            problem.put("request_digest", e.requestDigest());
        }
        byte[] json = JSON.writeValueAsBytes(problem);
        response.setStatus(e.status());
        response.setContentType("application/problem+json");
        response.setContentLength(json.length);
        response.getOutputStream().write(json);
    }

    private void publish(HttpServletRequest request, int status, boolean completed) {
        Passport passport = request.getAttribute(VERIFIED) instanceof Verified v ? v.passport() : null;
        String code = request.getAttribute(REJECTION) instanceof String rejection ? rejection : "allowed";
        Money amount = (Money) request.getAttribute(AMOUNT);
        KyaDecisionEvent event = new KyaDecisionEvent(code.equals("allowed"), code,
                passport == null ? null : passport.id(), passport == null ? null : passport.agentId(),
                request.getMethod(), properties.audience(), request.getRequestURI(), (String) request.getAttribute(ACTION),
                amount == null ? null : amount.value().toPlainString(), amount == null ? null : amount.currency(),
                status, completed);
        log.info("{}", event);
        events.publishEvent(event);
    }

    private byte[] readBody(HttpServletRequest request) throws IOException {
        int limit = Math.toIntExact(properties.maxBodySize().toBytes());
        byte[] body = request.getInputStream().readNBytes(limit + 1);
        if (body.length > limit) {
            throw KyaRejectedException.tooLarge(limit);
        }
        return body;
    }

    private static SignedRequest toSignedRequest(HttpServletRequest request, byte[] body) {
        Map<String, String> headers = new HashMap<>();
        for (String name : Collections.list(request.getHeaderNames())) {
            headers.put(name.toLowerCase(Locale.ROOT), Collections.list(request.getHeaders(name)).stream()
                    .map(String::strip).collect(Collectors.joining(", ")));
        }
        String authority = headers.getOrDefault("host", "").toLowerCase(Locale.ROOT);
        String defaultPort = request.isSecure() ? ":443" : ":80";
        if (authority.endsWith(defaultPort)) {
            authority = authority.substring(0, authority.length() - defaultPort.length());
        }
        return new SignedRequest(request.getMethod(), authority, request.getRequestURI(), request.getQueryString(), headers, body);
    }

    /** Lets the controller read the body we already consumed. */
    private static final class BufferedBodyRequest extends HttpServletRequestWrapper {
        private final byte[] body;

        BufferedBodyRequest(HttpServletRequest request, byte[] body) {
            super(request);
            this.body = body;
        }

        @Override
        public ServletInputStream getInputStream() {
            ByteArrayInputStream in = new ByteArrayInputStream(body);
            return new ServletInputStream() {
                @Override
                public int read() {
                    return in.read();
                }

                @Override
                public int read(byte[] b, int off, int len) {
                    return in.read(b, off, len);
                }

                @Override
                public boolean isFinished() {
                    return in.available() == 0;
                }

                @Override
                public boolean isReady() {
                    return true;
                }

                @Override
                public void setReadListener(ReadListener listener) {
                    throw new UnsupportedOperationException();
                }
            };
        }

        @Override
        public BufferedReader getReader() {
            Charset charset = getCharacterEncoding() == null ? StandardCharsets.UTF_8 : Charset.forName(getCharacterEncoding());
            return new BufferedReader(new InputStreamReader(getInputStream(), charset));
        }
    }
}
