package dev.kya.spring;

import dev.kya.verifier.ActionAuthorizer;
import dev.kya.verifier.KyaRejectedException;
import dev.kya.verifier.Money;
import dev.kya.verifier.RequestVerifier.Verified;
import java.lang.reflect.Method;
import java.util.function.Supplier;
import org.aopalliance.intercept.MethodInterceptor;
import org.aopalliance.intercept.MethodInvocation;
import org.springframework.aop.support.AopUtils;
import org.springframework.context.expression.MethodBasedEvaluationContext;
import org.springframework.core.DefaultParameterNameDiscoverer;
import org.springframework.core.annotation.AnnotatedElementUtils;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.web.context.request.RequestAttributes;
import org.springframework.web.context.request.RequestContextHolder;

/** Checks the action and its amount right before the controller method runs, on the arguments it will receive. */
final class KyaActionInterceptor implements MethodInterceptor {

    private final Supplier<ActionAuthorizer> authorizer;
    private final SpelExpressionParser parser = new SpelExpressionParser();
    private final DefaultParameterNameDiscoverer parameterNames = new DefaultParameterNameDiscoverer();

    KyaActionInterceptor(Supplier<ActionAuthorizer> authorizer) {
        this.authorizer = authorizer;
    }

    @Override
    public Object invoke(MethodInvocation invocation) throws Throwable {
        RequestAttributes request = RequestContextHolder.getRequestAttributes();
        if (request != null && request.getAttribute(KyaFilter.VERIFIED, RequestAttributes.SCOPE_REQUEST) instanceof Verified verified) {
            Method method = AopUtils.getMostSpecificMethod(invocation.getMethod(), invocation.getThis().getClass());
            KyaAction action = AnnotatedElementUtils.findMergedAnnotation(method, KyaAction.class);
            request.setAttribute(KyaFilter.ACTION, action.value(), RequestAttributes.SCOPE_REQUEST);
            Money amount = action.amount().isEmpty() ? null : amount(action, invocation, method);
            if (amount != null) {
                request.setAttribute(KyaFilter.AMOUNT, amount, RequestAttributes.SCOPE_REQUEST);
            }
            Money serviceLimit = action.approvalAbove().isEmpty() ? null : Money.parse(action.approvalAbove(), action.currency());
            request.setAttribute(KyaFilter.RESERVATION,
                    authorizer.get().authorize(verified, action.value(), amount, serviceLimit), RequestAttributes.SCOPE_REQUEST);
        }
        return invocation.proceed();
    }

    private Money amount(KyaAction action, MethodInvocation invocation, Method method) {
        Object value;
        try {
            var context = new MethodBasedEvaluationContext(null, method, invocation.getArguments(), parameterNames);
            value = parser.parseExpression(action.amount()).getValue(context);
        } catch (RuntimeException e) {
            value = null;
        }
        if (value == null) {
            throw KyaRejectedException.forbidden("amount-unknown", "the amount could not be read from the request");
        }
        try {
            return Money.parse(value.toString(), action.currency());
        } catch (IllegalArgumentException e) {
            throw KyaRejectedException.forbidden("amount-invalid", e.getMessage());
        }
    }
}
