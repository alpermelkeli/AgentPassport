package dev.kya.spring;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/** Names the visa action a controller method performs. Agents cannot call handlers without this annotation. */
@Documented
@Target(ElementType.METHOD)
@Retention(RetentionPolicy.RUNTIME)
public @interface KyaAction {

    /** The action as written in the visa, for example {@code order.create}. */
    String value();

    /** SpEL expression over the method's parameters, for example {@code #body.amount}. */
    String amount() default "";

    String currency() default "";

    /** This service's own rule: ask the principal above this amount, even if the visa would allow it. */
    String approvalAbove() default "";
}
