package dev.kya.verifier;

import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** The part of RFC 8941 structured fields that HTTP signatures need. Anything else is an error. */
final class StructuredFields {

    record Token(String value) { }

    /** {@code value} is a String, Long, Boolean, Token, byte[] or, for an inner list, a List of Item. */
    record Item(Object value, Map<String, Object> params) { }

    private final String in;
    private int pos;

    private StructuredFields(String in) {
        this.in = in;
    }

    static Map<String, Item> parseDictionary(String text) {
        StructuredFields p = new StructuredFields(text.strip());
        Map<String, Item> result = new LinkedHashMap<>();
        while (p.pos < p.in.length()) {
            String key = p.key();
            Item item = p.accept('=') ? p.itemOrInnerList() : new Item(true, p.params());
            if (result.put(key, item) != null) {
                throw p.error("duplicate key " + key);
            }
            p.skipWhitespace();
            if (p.pos == p.in.length()) {
                break;
            }
            p.expect(',');
            p.skipWhitespace();
            if (p.pos == p.in.length()) {
                throw p.error("trailing comma");
            }
        }
        return result;
    }

    static Item parseItem(String text) {
        StructuredFields p = new StructuredFields(text.strip());
        Item item = p.itemOrInnerList();
        if (p.pos != p.in.length()) {
            throw p.error("unexpected trailing characters");
        }
        return item;
    }

    /** Canonical form, as required for {@code @signature-params}. */
    static String serialize(Item item) {
        StringBuilder out = new StringBuilder();
        if (item.value() instanceof List<?> list) {
            out.append('(');
            for (int i = 0; i < list.size(); i++) {
                out.append(i == 0 ? "" : " ").append(serialize((Item) list.get(i)));
            }
            out.append(')');
        } else {
            out.append(bare(item.value()));
        }
        item.params().forEach((name, value) -> {
            out.append(';').append(name);
            if (!Boolean.TRUE.equals(value)) {
                out.append('=').append(bare(value));
            }
        });
        return out.toString();
    }

    private static String bare(Object value) {
        return switch (value) {
            case String s -> '"' + s.replace("\\", "\\\\").replace("\"", "\\\"") + '"';
            case Boolean b -> b ? "?1" : "?0";
            case byte[] bytes -> ':' + Base64.getEncoder().encodeToString(bytes) + ':';
            case Token t -> t.value();
            default -> value.toString();
        };
    }

    private Item itemOrInnerList() {
        if (!accept('(')) {
            return new Item(bareItem(), params());
        }
        List<Item> items = new ArrayList<>();
        skipSpaces();
        while (!accept(')')) {
            items.add(new Item(bareItem(), params()));
            if (peek() != ')' && peek() != ' ') {
                throw error("expected space or )");
            }
            skipSpaces();
        }
        return new Item(items, params());
    }

    private Map<String, Object> params() {
        Map<String, Object> params = new LinkedHashMap<>();
        while (accept(';')) {
            skipSpaces();
            String key = key();
            if (params.put(key, accept('=') ? bareItem() : true) != null) {
                throw error("duplicate parameter " + key);
            }
        }
        return params;
    }

    private Object bareItem() {
        char c = peek();
        if (c == '"') {
            return string();
        }
        if (c == ':') {
            int end = in.indexOf(':', pos + 1);
            if (end < 0) {
                throw error("unterminated byte sequence");
            }
            byte[] bytes = Base64.getDecoder().decode(in.substring(pos + 1, end));
            pos = end + 1;
            return bytes;
        }
        if (c == '?') {
            pos++;
            if (accept('1')) {
                return true;
            }
            expect('0');
            return false;
        }
        int start = pos;
        if (c == '-' || isDigit(c)) {
            pos++;
            while (isDigit(peek())) {
                pos++;
            }
            if (pos - start > 15 || peek() == '.') {
                throw error("unsupported number");
            }
            return Long.valueOf(in.substring(start, pos));
        }
        if (isAlpha(c) || c == '*') {
            while (isAlpha(peek()) || isDigit(peek()) || (peek() != 0 && "!#$%&'*+-.^_`|~:/".indexOf(peek()) >= 0)) {
                pos++;
            }
            return new Token(in.substring(start, pos));
        }
        throw error("unexpected character");
    }

    private String string() {
        expect('"');
        StringBuilder out = new StringBuilder();
        while (true) {
            char c = next();
            if (c == '"') {
                return out.toString();
            }
            if (c == '\\') {
                c = next();
                if (c != '"' && c != '\\') {
                    throw error("invalid escape");
                }
            } else if (c < 0x20 || c > 0x7e) {
                throw error("invalid character in string");
            }
            out.append(c);
        }
    }

    private String key() {
        int start = pos;
        char c = peek();
        if (!(c >= 'a' && c <= 'z') && c != '*') {
            throw error("invalid key");
        }
        while ((peek() >= 'a' && peek() <= 'z') || isDigit(peek()) || (peek() != 0 && "_-.*".indexOf(peek()) >= 0)) {
            pos++;
        }
        return in.substring(start, pos);
    }

    private static boolean isDigit(char c) {
        return c >= '0' && c <= '9';
    }

    private static boolean isAlpha(char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
    }

    private char peek() {
        return pos < in.length() ? in.charAt(pos) : 0;
    }

    private char next() {
        if (pos >= in.length()) {
            throw error("unexpected end");
        }
        return in.charAt(pos++);
    }

    private boolean accept(char c) {
        if (pos < in.length() && in.charAt(pos) == c) {
            pos++;
            return true;
        }
        return false;
    }

    private void expect(char c) {
        if (!accept(c)) {
            throw error("expected " + c);
        }
    }

    private void skipSpaces() {
        while (accept(' ')) { }
    }

    private void skipWhitespace() {
        while (accept(' ') || accept('\t')) { }
    }

    private IllegalArgumentException error(String message) {
        return new IllegalArgumentException(message + " at position " + pos);
    }
}
