package dev.kya.verifier;

import dev.kya.verifier.StructuredFields.Item;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.Predicate;

/** One RFC 9421 signature taken from the Signature-Input and Signature headers. */
record HttpSignature(List<String> components, Item input, byte[] value) {

    /** Finds the only signature matching the filter. */
    static HttpSignature parse(String signatureInput, String signature, Predicate<Map<String, Object>> filter) {
        Item input = null;
        String label = null;
        for (var entry : StructuredFields.parseDictionary(signatureInput).entrySet()) {
            if (filter.test(entry.getValue().params())) {
                if (input != null) {
                    throw new IllegalArgumentException("more than one matching signature");
                }
                label = entry.getKey();
                input = entry.getValue();
            }
        }
        if (input == null || !(input.value() instanceof List<?> list)) {
            throw new IllegalArgumentException("no matching signature");
        }
        List<String> components = new ArrayList<>();
        for (Object element : list) {
            Item component = (Item) element;
            if (!(component.value() instanceof String name) || !component.params().isEmpty()) {
                throw new IllegalArgumentException("unsupported component");
            }
            components.add(name);
        }
        if (new HashSet<>(components).size() != components.size()) {
            throw new IllegalArgumentException("duplicate component");
        }
        Item value = StructuredFields.parseDictionary(signature).get(label);
        if (value == null || !(value.value() instanceof byte[] bytes)) {
            throw new IllegalArgumentException("no signature value for " + label);
        }
        Object alg = input.params().get("alg");
        if (alg != null && !"ed25519".equals(alg)) {
            throw new IllegalArgumentException("unsupported algorithm");
        }
        return new HttpSignature(List.copyOf(components), input, bytes);
    }

    String text(String param) {
        return input.params().get(param) instanceof String s && !s.isEmpty() ? s : missing(param);
    }

    long time(String param) {
        return input.params().get(param) instanceof Long l ? l : missing(param);
    }

    private static <T> T missing(String param) {
        throw new IllegalArgumentException("missing or invalid parameter " + param);
    }

    /** The exact text that was signed (RFC 9421, section 2.5). */
    String base(SignedRequest request) {
        StringBuilder base = new StringBuilder();
        for (String name : components) {
            String value = switch (name) {
                case "@method" -> request.method();
                case "@authority" -> request.authority();
                case "@path" -> request.path();
                case "@query" -> "?" + Objects.requireNonNullElse(request.query(), "");
                default -> request.header(name);
            };
            if (value == null) {
                throw new IllegalArgumentException("component " + name + " is not supported or not in the request");
            }
            if (!value.chars().allMatch(c -> c >= 0x20 && c <= 0x7e)) {
                throw new IllegalArgumentException("component " + name + " contains invalid characters");
            }
            base.append('"').append(name).append("\": ").append(value).append('\n');
        }
        return base.append("\"@signature-params\": ").append(StructuredFields.serialize(input)).toString();
    }
}
