package ru.safoev.audit.aop;

import java.util.Map;
import java.util.UUID;

/**
 * Records an audit failure that must survive a rolled-back business transaction.
 *
 * <p>The Spring Boot starter supplies a {@code REQUIRES_NEW} implementation.
 * Applications using {@link AuditAspect} directly may omit it; in that case the
 * aspect records the failure through {@code AuditTrail.failure} directly.
 */
@FunctionalInterface
public interface AuditExceptionRecorder {

    /**
     * Persists one failure event.
     */
    void record(
            String eventType,
            UUID actorId,
            UUID targetId,
            String errorCode,
            Map<String, String> details
    );
}
