package dev.kya.spring;

import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.util.Assert;
import org.springframework.util.unit.DataSize;

/**
 * @param issuer origin of the passport authority, for example {@code https://pa.kya.dev}
 * @param audience this service's public host, for example {@code shop.example.com}
 * @param mode whether requests without a passport are served
 * @param revocationRefresh how often the revocation list is fetched
 * @param revocationMaxAge requests are refused when the list is older than this
 * @param requireSignedQuery also refuse requests whose query string is not covered by the signature
 * @param maxBodySize largest body accepted on a signed request
 * @param eventsUrl where to report decisions, or null to keep them local
 * @param eventsToken bearer token for {@code eventsUrl}
 */
@ConfigurationProperties("kya")
public record KyaProperties(String issuer, String audience,
                            @DefaultValue("optional") Mode mode,
                            @DefaultValue("30s") Duration revocationRefresh,
                            @DefaultValue("60s") Duration revocationMaxAge,
                            @DefaultValue("false") boolean requireSignedQuery,
                            @DefaultValue("1MB") DataSize maxBodySize,
                            String eventsUrl, String eventsToken) {

    public enum Mode { OPTIONAL, REQUIRED }

    public KyaProperties {
        Assert.hasText(issuer, "kya.issuer must be set");
        Assert.hasText(audience, "kya.audience must be set");
    }
}
