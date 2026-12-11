package ru.safoev.audit.aop;

import org.aspectj.lang.ProceedingJoinPoint;
import org.aspectj.lang.annotation.Around;
import org.aspectj.lang.annotation.Aspect;
import org.aspectj.lang.reflect.MethodSignature;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.expression.MethodBasedEvaluationContext;
import org.springframework.core.DefaultParameterNameDiscoverer;
import org.springframework.core.ParameterNameDiscoverer;
import org.springframework.expression.EvaluationContext;
import org.springframework.expression.Expression;
import org.springframework.expression.ExpressionParser;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.util.StringUtils;
import ru.safoev.audit.core.AuditOutcome;
import ru.safoev.audit.core.AuditTrail;

import java.lang.reflect.Method;
import java.math.BigDecimal;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;

/**
 * Spring AOP implementation for {@link Audit}.
 *
 * <p>The aspect is deliberately storage-agnostic: it builds the event metadata
 * and delegates persistence to {@link AuditTrail}. The Spring Boot starter
 * registers it automatically when the AOP module is present.
 */
@Aspect
public class AuditAspect {

    private static final Logger log = LoggerFactory.getLogger(AuditAspect.class);

    private final AuditTrail auditTrail;
    private final AuditActorProvider actorProvider;
    private final AuditExceptionRecorder exceptionRecorder;
    private final ExpressionParser expressionParser = new SpelExpressionParser();
    private final ParameterNameDiscoverer parameterNameDiscoverer =
            new DefaultParameterNameDiscoverer();

    public AuditAspect(AuditTrail auditTrail) {
        this(auditTrail, AuditActorProvider.empty(), null);
    }

    public AuditAspect(
            AuditTrail auditTrail,
            AuditActorProvider actorProvider,
            AuditExceptionRecorder exceptionRecorder
    ) {
        this.auditTrail = Objects.requireNonNull(auditTrail, "auditTrail must not be null");
        this.actorProvider = Objects.requireNonNull(actorProvider, "actorProvider must not be null");
        this.exceptionRecorder = exceptionRecorder;
    }

    @Around("@annotation(audit)")
    public Object audit(ProceedingJoinPoint joinPoint, Audit audit) throws Throwable {
        Method method = ((MethodSignature) joinPoint.getSignature()).getMethod();
        Object result;
        try {
            result = joinPoint.proceed();
        } catch (Throwable failure) {
            if (audit.auditException()) {
                recordException(joinPoint, method, audit, failure);
            }
            throw failure;
        }

        recordResult(joinPoint, method, audit, result);
        return result;
    }

    private void recordResult(
            ProceedingJoinPoint joinPoint,
            Method method,
            Audit audit,
            Object result
    ) {
        EvaluationContext context = evaluationContext(joinPoint, method, result, null);
        String eventType = eventType(audit);
        UUID actorId = resolveActor(audit, context, true);
        UUID targetId = resolveUuid(audit.targetId(), context, "targetId", true);
        Map<String, String> details = resolveDetails(audit, context, true);

        if (audit.outcome() == AuditOutcome.FAILURE) {
            auditTrail.failure(
                    eventType,
                    actorId,
                    targetId,
                    errorCode(audit),
                    details
            );
            return;
        }

        auditTrail.success(eventType, actorId, targetId, details);
    }

    private void recordException(
            ProceedingJoinPoint joinPoint,
            Method method,
            Audit audit,
            Throwable failure
    ) {
        try {
            EvaluationContext context = evaluationContext(joinPoint, method, null, failure);
            String eventType = eventType(audit);
            UUID actorId = resolveActor(audit, context, false);
            UUID targetId = resolveUuid(audit.targetId(), context, "targetId", false);
            Map<String, String> details = resolveDetails(audit, context, false);
            String errorCode = StringUtils.hasText(audit.exceptionErrorCode())
                    ? audit.exceptionErrorCode().trim()
                    : "UNEXPECTED_ERROR";

            if (exceptionRecorder != null) {
                exceptionRecorder.record(eventType, actorId, targetId, errorCode, details);
            } else {
                auditTrail.failure(eventType, actorId, targetId, errorCode, details);
            }
        } catch (RuntimeException auditFailure) {
            log.error("Failed to record exception audit event for {}", method, auditFailure);
        }
    }

    private EvaluationContext evaluationContext(
            ProceedingJoinPoint joinPoint,
            Method method,
            Object result,
            Throwable failure
    ) {
        MethodBasedEvaluationContext context = new MethodBasedEvaluationContext(
                joinPoint.getTarget(),
                method,
                joinPoint.getArgs(),
                parameterNameDiscoverer
        );
        context.setVariable("result", result);
        if (failure != null) {
            context.setVariable("exception", failure);
        }
        return context;
    }

    private UUID resolveActor(Audit audit, EvaluationContext context, boolean failOnError) {
        if (StringUtils.hasText(audit.actorId())) {
            return resolveUuid(audit.actorId(), context, "actorId", failOnError);
        }
        return actorProvider.currentActorId().orElse(null);
    }

    private UUID resolveUuid(
            String expression,
            EvaluationContext context,
            String field,
            boolean failOnError
    ) {
        if (!StringUtils.hasText(expression)) {
            return null;
        }

        Object value;
        try {
            value = expression(expression).getValue(context);
        } catch (RuntimeException e) {
            if (failOnError) {
                throw new IllegalStateException("@Audit " + field + " expression failed: " + expression, e);
            }
            log.warn("Could not evaluate @Audit {} expression '{}'", field, expression, e);
            return null;
        }

        if (value == null) {
            return null;
        }
        if (value instanceof UUID uuid) {
            return uuid;
        }

        try {
            return UUID.fromString(value.toString().trim());
        } catch (IllegalArgumentException e) {
            if (failOnError) {
                throw new IllegalStateException(
                        "@Audit " + field + " expression must resolve to a UUID: " + expression,
                        e
                );
            }
            log.warn("@Audit {} expression '{}' did not resolve to a UUID", field, expression);
            return null;
        }
    }

    private Map<String, String> resolveDetails(
            Audit audit,
            EvaluationContext context,
            boolean failOnError
    ) {
        Map<String, String> details = new LinkedHashMap<>();
        for (AuditDetail detail : audit.details()) {
            if (!StringUtils.hasText(detail.key())) {
                if (failOnError) {
                    throw new IllegalStateException("@Audit detail key must not be blank");
                }
                continue;
            }
            try {
                Object value = expression(detail.value()).getValue(context);
                if (value != null) {
                    details.put(detail.key().trim(), stringValue(value));
                }
            } catch (RuntimeException e) {
                if (failOnError) {
                    throw new IllegalStateException(
                            "@Audit detail '" + detail.key() + "' expression failed: " + detail.value(),
                            e
                    );
                }
                log.warn("Could not evaluate @Audit detail '{}'", detail.key(), e);
            }
        }
        return Map.copyOf(details);
    }

    private Expression expression(String value) {
        if (!StringUtils.hasText(value)) {
            throw new IllegalArgumentException("SpEL expression must not be blank");
        }
        return expressionParser.parseExpression(value);
    }

    private static String eventType(Audit audit) {
        if (!StringUtils.hasText(audit.eventType())) {
            throw new IllegalStateException("@Audit eventType must not be blank");
        }
        return audit.eventType().trim();
    }

    private static String errorCode(Audit audit) {
        return StringUtils.hasText(audit.errorCode())
                ? audit.errorCode().trim()
                : "AUDIT_FAILURE";
    }

    private static String stringValue(Object value) {
        if (value instanceof BigDecimal decimal) {
            return decimal.toPlainString();
        }
        if (value instanceof Enum<?> enumeration) {
            return enumeration.name();
        }
        return String.valueOf(value);
    }
}
