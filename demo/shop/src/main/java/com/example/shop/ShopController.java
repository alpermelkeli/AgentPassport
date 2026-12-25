package com.example.shop;

import com.example.shop.Shop.Order;
import com.example.shop.Shop.Product;
import dev.kya.spring.KyaAction;
import dev.kya.spring.KyaContext;
import java.math.BigDecimal;
import java.security.MessageDigest;
import java.util.List;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
class ShopController {

    record OrderRequest(String item, int qty, BigDecimal amount) { }

    record TransferRequest(String iban, BigDecimal amount) { }

    private final Shop shop;

    private final String apiKey;

    /** @param apiKey staff key; without one, nobody can use the staff endpoint */
    ShopController(Shop shop, @Value("${shop.api-key:}") String apiKey) {
        this.shop = shop;
        this.apiKey = apiKey;
    }

    @GetMapping("/api/products")
    @KyaAction("catalog.read")
    List<Product> products(@RequestParam(defaultValue = "") String q) {
        return shop.search(q);
    }

    @PostMapping("/api/orders")
    @KyaAction(value = "order.create", amount = "#body.amount", currency = "TRY")
    ResponseEntity<Order> create(@RequestBody OrderRequest body, KyaContext kya) {
        return ResponseEntity.status(201)
                .body(shop.order(body.item(), body.qty(), body.amount(), kya.agentId(), kya.principal()));
    }

    /** For shop staff, who use an API key, or an agent whose visa says so. It moves no real money. */
    @PostMapping("/api/transfer")
    @KyaAction(value = "funds.transfer", amount = "#body.amount", currency = "TRY")
    ResponseEntity<TransferRequest> transfer(@RequestBody TransferRequest body, KyaContext kya,
                                             @RequestHeader(value = "X-Api-Key", required = false) String key) {
        boolean staff = !apiKey.isEmpty() && key != null && MessageDigest.isEqual(apiKey.getBytes(), key.getBytes());
        if (!kya.isAgent() && !staff) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "staff key required");
        }
        return ResponseEntity.status(201).body(body);
    }

    /** Not annotated on purpose: agents get "not available to agents" here. */
    @GetMapping("/api/about")
    String about() {
        return "AgentPassport demo shop";
    }
}
