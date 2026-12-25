package dev.kya.console;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.util.Assert;

/**
 * @param platformUrl where the passport authority, ledger and observer are reached
 * @param serviceToken shared with the platform and the signing proxy until they talk over mutual TLS
 * @param operatorGroup members of this group see and revoke every agent, but cannot approve for others
 */
@ConfigurationProperties("console")
record ConsoleProperties(String platformUrl, String serviceToken, String operatorGroup) {
    ConsoleProperties {
        Assert.hasText(serviceToken, "console.service-token must be set");
        Assert.hasText(operatorGroup, "console.operator-group must be set");
    }
}
