package com.example.shop;

import java.math.BigDecimal;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

/** In-memory catalog and orders; enough for the demo, gone after a restart. */
@Service
class Shop {

    record Product(String id, String name, BigDecimal price, int stock) { }

    record Order(long id, String item, int qty, BigDecimal amount, String placedByAgent, String onBehalfOf) { }

    private final Map<String, Product> products = new LinkedHashMap<>();
    private long nextOrderId = 5521;

    Shop() {
        add("usb-c-cable", "USB-C cable, 1 m", 90, 500);
        add("usb-c-hub-4", "USB-C hub, 4-port", 260, 50);
        add("usb-c-hub-7", "USB-C hub, 7-port", 450, 50);
        add("usb-c-dock", "USB-C dock (sold out)", 180, 0);
        add("mouse", "Wireless mouse", 220, 80);
    }

    private void add(String id, String name, int price, int stock) {
        products.put(id, new Product(id, name, BigDecimal.valueOf(price), stock));
    }

    synchronized List<Product> search(String query) {
        String q = query.toLowerCase(Locale.ROOT);
        return products.values().stream()
                .filter(p -> p.id().contains(q) || p.name().toLowerCase(Locale.ROOT).contains(q)).toList();
    }

    synchronized Order order(String item, int qty, BigDecimal amount, String agent, String principal) {
        Product product = products.get(item);
        if (product == null) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "no such product");
        }
        if (qty < 1) {
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_CONTENT, "quantity must be at least 1");
        }
        // The verifier checks the visa against the amount in the request, so that amount has to be the real price.
        if (amount == null || product.price().multiply(BigDecimal.valueOf(qty)).compareTo(amount) != 0) {
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_CONTENT, "amount does not match the price");
        }
        if (product.stock() < qty) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "out of stock");
        }
        products.put(item, new Product(item, product.name(), product.price(), product.stock() - qty));
        return new Order(nextOrderId++, item, qty, amount, agent, principal);
    }
}
