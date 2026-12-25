package dev.kya.spring;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.boot.webmvc.autoconfigure.WebMvcAutoConfiguration;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

class StartupGuardTest {

    @RestController
    static class Enforceable {
        @GetMapping("/a")
        @KyaAction("a")
        String a() {
            return "a";
        }
    }

    @RestController
    static class NotEnforceable {
        @GetMapping("/b")
        @KyaAction("b")
        final String b() {
            return "b";
        }
    }

    private final WebApplicationContextRunner runner = new WebApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(WebMvcAutoConfiguration.class, KyaAutoConfiguration.class))
            .withPropertyValues("kya.issuer=http://127.0.0.1:1", "kya.audience=shop.example.com");

    @Test
    void refusesToStartWhenTheCheckWouldBeSkipped() {
        runner.withBean(Enforceable.class).run(context -> assertThat(context).hasNotFailed());
        runner.withBean(NotEnforceable.class).run(context -> assertThat(context).getFailure()
                .hasMessageContaining("cannot be enforced"));
    }
}
