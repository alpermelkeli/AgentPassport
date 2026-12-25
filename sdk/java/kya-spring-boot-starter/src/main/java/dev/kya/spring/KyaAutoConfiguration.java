package dev.kya.spring;

import dev.kya.verifier.ActionAuthorizer;
import dev.kya.verifier.AuthorityClient;
import dev.kya.verifier.KyaRejectedException;
import dev.kya.verifier.RequestVerifier;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.time.Clock;
import java.util.List;
import org.springframework.aop.framework.Advised;
import org.springframework.aop.framework.autoproxy.AbstractBeanFactoryAwareAdvisingPostProcessor;
import org.springframework.aop.support.DefaultPointcutAdvisor;
import org.springframework.aop.support.annotation.AnnotationMatchingPointcut;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.SmartInitializingSingleton;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBooleanProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.context.annotation.Bean;
import org.springframework.core.Ordered;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.HandlerExceptionResolver;
import org.springframework.web.servlet.HandlerInterceptor;
import org.springframework.web.servlet.ModelAndView;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

/** Protects a Spring MVC application: add the dependency, set {@code kya.*}, annotate with {@link KyaAction}. */
@AutoConfiguration
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnBooleanProperty(name = "kya.enabled", matchIfMissing = true)
@EnableConfigurationProperties(KyaProperties.class)
public class KyaAutoConfiguration {

    private final Clock clock = Clock.systemUTC();

    @Bean
    AuthorityClient kyaAuthorityClient(KyaProperties p) {
        return new AuthorityClient(p.issuer(), p.revocationRefresh(), p.revocationMaxAge(), clock);
    }

    @Bean
    ActionAuthorizer kyaActionAuthorizer(AuthorityClient authority, KyaProperties p) {
        return new ActionAuthorizer(authority, p.audience(), clock);
    }

    @Bean
    FilterRegistrationBean<KyaFilter> kyaFilter(AuthorityClient authority, KyaProperties p, ApplicationEventPublisher events) {
        RequestVerifier verifier = new RequestVerifier(authority, p.audience(), p.requireSignedQuery(), clock);
        FilterRegistrationBean<KyaFilter> registration = new FilterRegistrationBean<>(new KyaFilter(verifier, p, events));
        registration.setOrder(Ordered.HIGHEST_PRECEDENCE + 100);
        return registration;
    }

    @Bean
    static KyaActionPostProcessor kyaActionPostProcessor(ObjectProvider<ActionAuthorizer> authorizer) {
        return new KyaActionPostProcessor(new KyaActionInterceptor(authorizer::getObject));
    }

    @Bean
    @ConditionalOnProperty("kya.events-url")
    KyaEventReporter kyaEventReporter(KyaProperties p) {
        return new KyaEventReporter(p.eventsUrl(), p.eventsToken());
    }

    @Bean
    WebMvcConfigurer kyaWebMvcConfigurer() {
        return new KyaWebMvcConfigurer();
    }

    /** Refuses to start if an annotated controller method would run without the check. */
    @Bean
    SmartInitializingSingleton kyaActionGuard(ObjectProvider<RequestMappingHandlerMapping> mappings) {
        return () -> mappings.stream().flatMap(mapping -> mapping.getHandlerMethods().values().stream())
                .filter(handler -> handler.hasMethodAnnotation(KyaAction.class))
                .map(HandlerMethod::createWithResolvedBean)
                .filter(handler -> !(handler.getBean() instanceof Advised advised) || !advised.isProxyTargetClass()
                        || java.util.Arrays.stream(advised.getAdvisors()).noneMatch(a -> a.getAdvice() instanceof KyaActionInterceptor)
                        || java.lang.reflect.Modifier.isFinal(handler.getMethod().getModifiers()))
                .findAny().ifPresent(handler -> {
                    throw new IllegalStateException("@KyaAction cannot be enforced on " + handler + "; make the method non-final");
                });
    }

    static final class KyaActionPostProcessor extends AbstractBeanFactoryAwareAdvisingPostProcessor {
        KyaActionPostProcessor(KyaActionInterceptor interceptor) {
            setProxyTargetClass(true);
            setBeforeExistingAdvisors(true);
            advisor = new DefaultPointcutAdvisor(new AnnotationMatchingPointcut(null, KyaAction.class, true), interceptor);
        }
    }

    private static final class KyaWebMvcConfigurer
            implements WebMvcConfigurer, HandlerInterceptor, HandlerExceptionResolver {

        @Override
        public void addInterceptors(InterceptorRegistry registry) {
            registry.addInterceptor(this);
        }

        @Override
        public void extendHandlerExceptionResolvers(List<HandlerExceptionResolver> resolvers) {
            resolvers.add(0, this);
        }

        /** An agent may only reach handlers that say which visa action they are. */
        @Override
        public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) {
            if (request.getDispatcherType() != DispatcherType.ERROR && request.getAttribute(KyaFilter.VERIFIED) != null
                    && !(handler instanceof HandlerMethod method && method.hasMethodAnnotation(KyaAction.class))) {
                throw KyaRejectedException.forbidden("action-not-mapped", "this endpoint is not available to agents");
            }
            return true;
        }

        @Override
        public ModelAndView resolveException(HttpServletRequest request, HttpServletResponse response, Object handler, Exception e) {
            if (!(e instanceof KyaRejectedException rejected)) {
                return null;
            }
            try {
                KyaFilter.reject(request, response, rejected);
                return new ModelAndView();
            } catch (IOException io) {
                throw new UncheckedIOException(io);
            }
        }
    }
}
