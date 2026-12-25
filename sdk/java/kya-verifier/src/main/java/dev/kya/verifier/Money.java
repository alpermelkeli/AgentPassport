package dev.kya.verifier;

import java.math.BigDecimal;
import java.util.regex.Pattern;
import tools.jackson.databind.JsonNode;

public record Money(BigDecimal value, String currency) {

    /** Bounded on purpose: adding or printing something like 1e999999999 would exhaust the memory. */
    private static final Pattern DECIMAL = Pattern.compile("-?\\d{1,18}(\\.\\d{1,12})?([eE][+-]?\\d)?");

    /** @throws IllegalArgumentException if the text is not a decimal number of reasonable size */
    public static Money parse(String value, String currency) {
        if (!DECIMAL.matcher(value).matches()) {
            throw new IllegalArgumentException("not a valid amount");
        }
        return new Money(new BigDecimal(value), currency);
    }

    static Money from(JsonNode node) {
        if (node.isMissingNode() || node.isNull()) {
            return null;
        }
        if (!node.path("value").isNumber() || !node.path("currency").isString()) {
            throw new IllegalArgumentException("malformed amount in visa");
        }
        return parse(node.path("value").decimalValue().toString(), node.path("currency").asString());
    }

    /** True if this limit is at least as strict as the other one, where null means "no limit". */
    static boolean within(Money limit, Money outer) {
        return outer == null
                || limit != null && limit.currency.equals(outer.currency) && limit.value.compareTo(outer.value) <= 0;
    }

    @Override
    public String toString() {
        return value.toPlainString() + " " + currency;
    }
}
