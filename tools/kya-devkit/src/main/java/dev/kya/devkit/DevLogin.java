package dev.kya.devkit;

import static dev.kya.devkit.DevAuthority.map;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.math.BigInteger;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** Development stand-in for the university's OpenID Connect provider. There are no passwords: you pick who you are. */
final class DevLogin {

    private static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();
    private static final Map<String, List<String>> USERS = Map.of(
            "alper@cs.example.edu", List.of("Alper", "hacettepe-cs/design-team"),
            "mete@cs.example.edu", List.of("Mete", "hacettepe-cs/design-team"),
            "operator@cs.example.edu", List.of("Platform operator", "kya-operators"));

    private record Code(String user, String challenge, String nonce, String client, Instant expires) { }

    private final String issuer;
    private final String redirectUri;
    private final KeyPair key;
    private final Map<String, Code> codes = new ConcurrentHashMap<>();

    DevLogin(HttpServer server, String issuer, String redirectUri) {
        this.issuer = issuer;
        this.redirectUri = redirectUri;
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            key = generator.generateKeyPair();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
        server.createContext("/idp/.well-known/openid-configuration", e -> DevPlatform.reply(e, 200, map(
                "issuer", issuer, "authorization_endpoint", issuer + "/authorize", "token_endpoint", issuer + "/token",
                "jwks_uri", issuer + "/jwks", "response_types_supported", List.of("code"), "subject_types_supported", List.of("public"),
                "id_token_signing_alg_values_supported", List.of("RS256"), "code_challenge_methods_supported", List.of("S256"))));
        server.createContext("/idp/jwks", e -> DevPlatform.reply(e, 200, Map.of("keys", List.of(jwk()))));
        server.createContext("/idp/authorize", this::authorize);
        server.createContext("/idp/token", this::token);
    }

    String issuer() {
        return issuer;
    }

    private void authorize(HttpExchange exchange) throws IOException {
        Map<String, String> q = form(exchange.getRequestURI().getRawQuery());
        if (!redirectUri.equals(q.get("redirect_uri")) || !"S256".equals(q.get("code_challenge_method")) || q.get("state") == null) {
            DevPlatform.reply(exchange, 400, Map.of("error", "invalid_request"));
            return;
        }
        if (USERS.containsKey(q.getOrDefault("user", ""))) {
            String code = random();
            codes.put(code, new Code(q.get("user"), q.get("code_challenge"), q.get("nonce"), q.get("client_id"), Instant.now().plusSeconds(60)));
            exchange.getResponseHeaders().set("Location", redirectUri + "?code=" + code + "&state=" + encode(q.get("state")));
            exchange.sendResponseHeaders(302, -1);
            exchange.close();
            return;
        }
        StringBuilder page = new StringBuilder("<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>Development login</title>"
                + "<style>body{font:16px system-ui;max-width:26rem;margin:15vh auto;padding:0 1rem}a{display:block;padding:.8rem 1rem;margin:.5rem 0;"
                + "border:1px solid #bbb;border-radius:6px;color:inherit;text-decoration:none}a:hover{border-color:#333}</style>"
                + "<h1>Development login</h1><p>Stands in for the university sign-in. Continue as:</p>");
        USERS.keySet().stream().sorted().forEach(user -> page.append("<a href=\"?").append(exchange.getRequestURI().getRawQuery()
                .replace("&", "&amp;").replace("\"", "%22").replace("<", "%3C")).append("&amp;user=").append(encode(user)).append("\">").append(user).append("</a>"));
        byte[] html = page.toString().getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "text/html; charset=utf-8");
        exchange.sendResponseHeaders(200, html.length);
        exchange.getResponseBody().write(html);
        exchange.close();
    }

    private void token(HttpExchange exchange) throws IOException {
        Map<String, String> form = form(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
        Code code = form.get("code") == null ? null : codes.remove(form.get("code"));
        String verifier = form.getOrDefault("code_verifier", "");
        if (code == null || code.expires().isBefore(Instant.now())
                || !B64.encodeToString(DevAuthority.sha256(verifier.getBytes(StandardCharsets.US_ASCII))).equals(code.challenge())) {
            DevPlatform.reply(exchange, 400, Map.of("error", "invalid_grant"));
            return;
        }
        long now = Instant.now().getEpochSecond();
        List<String> user = USERS.get(code.user());
        String idToken = jwt(map("iss", issuer, "sub", code.user(), "aud", code.client(), "iat", now, "exp", now + 3600, "auth_time", now,
                "nonce", code.nonce(), "name", user.get(0), "groups", List.of(user.get(1))));
        DevPlatform.reply(exchange, 200, map("access_token", random(), "token_type", "Bearer", "expires_in", 3600, "id_token", idToken));
    }

    private String jwt(Map<String, Object> claims) {
        try {
            String input = B64.encodeToString(DevAuthority.JSON.writeValueAsBytes(map("alg", "RS256", "kid", "dev"))) + "."
                    + B64.encodeToString(DevAuthority.JSON.writeValueAsBytes(claims));
            Signature signature = Signature.getInstance("SHA256withRSA");
            signature.initSign(key.getPrivate());
            signature.update(input.getBytes(StandardCharsets.US_ASCII));
            return input + "." + B64.encodeToString(signature.sign());
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private Map<String, Object> jwk() {
        RSAPublicKey rsa = (RSAPublicKey) key.getPublic();
        return map("kty", "RSA", "use", "sig", "alg", "RS256", "kid", "dev", "n", unsigned(rsa.getModulus()), "e", unsigned(rsa.getPublicExponent()));
    }

    private static String unsigned(BigInteger value) {
        byte[] bytes = value.toByteArray();
        return B64.encodeToString(bytes[0] == 0 ? java.util.Arrays.copyOfRange(bytes, 1, bytes.length) : bytes);
    }

    static String random() {
        byte[] bytes = new byte[32];
        new SecureRandom().nextBytes(bytes);
        return B64.encodeToString(bytes);
    }

    private static String encode(String text) {
        return URLEncoder.encode(text, StandardCharsets.UTF_8);
    }

    static Map<String, String> form(String text) {
        Map<String, String> result = new HashMap<>();
        for (String pair : text == null ? new String[0] : text.split("&")) {
            int equals = pair.indexOf('=');
            if (equals > 0) {
                result.put(pair.substring(0, equals), URLDecoder.decode(pair.substring(equals + 1), StandardCharsets.UTF_8));
            }
        }
        return result;
    }
}
