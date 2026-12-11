package ru.safoev.audit.aop;

import ru.safoev.audit.core.AuditOutcome;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Declaratively appends an audit event around a public method invocation.
 *
 * <p>The annotation is evaluated by {@link AuditAspect}:
 * <ul>
 *     <li>{@link #eventType()} is the audit event type;</li>
 *     <li>{@link #targetId()} and {@link #actorId()} are SpEL expressions;</li>
 *     <li>{@link #details()} maps detail keys to SpEL expressions;</li>
 *     <li>when the method returns normally and {@link #outcome()} is
 *     {@link AuditOutcome#SUCCESS}, {@code AuditTrail.success} is called;</li>
 *     <li>when the method returns normally and {@link #outcome()} is
 *     {@link AuditOutcome#FAILURE}, {@code AuditTrail.failure} is called;</li>
 *     <li>when the method throws and {@link #auditException()} is true, a
 *     failure event is recorded and the original exception is rethrown.</li>
 * </ul>
 *
 * <p>Expressions can use method parameters by name, {@code #result} for a
 * normal return value, and {@code #exception} on the exception path. Parameter
 * names require the application to be compiled with {@code -parameters}; the
 * Maven configuration in this repository does that for Java 21.
 *
 * <p>The annotation should be placed on a concrete public method that is
 * reached through a Spring proxy. Self-invocation inside the same bean is not
 * intercepted by Spring AOP.
 */
@Target(ElementType.METHOD)
@Retention(RetentionPolicy.RUNTIME)
@Documented
public @interface Audit {

    /**
     * Application-defined event type.
     */
    String eventType();

    /**
     * Optional SpEL expression resolving the actor UUID.
     * When empty, the configured {@link AuditActorProvider} is used.
     */
    String actorId() default "";

    /**
     * Optional SpEL expression resolving the target UUID.
     * For a normal return value use, for example, {@code #result.id}.
     */
    String targetId() default "";

    /**
     * Outcome for a normal method return.
     */
    AuditOutcome outcome() default AuditOutcome.SUCCESS;

    /**
     * Error code used when {@link #outcome()} is {@link AuditOutcome#FAILURE}.
     */
    String errorCode() default "AUDIT_FAILURE";

    /**
     * Error code used when the method throws an exception.
     */
    String exceptionErrorCode() default "UNEXPECTED_ERROR";

    /**
     * Whether an exception should produce an audit failure event.
     */
    boolean auditException() default true;

    /**
     * Additional flat string details, each resolved with SpEL.
     */
    AuditDetail[] details() default {};
}
