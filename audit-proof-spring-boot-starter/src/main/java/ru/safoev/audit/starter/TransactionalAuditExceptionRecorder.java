package ru.safoev.audit.starter;

import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import ru.safoev.audit.aop.AuditExceptionRecorder;
import ru.safoev.audit.core.AuditTrail;

import java.util.Map;
import java.util.Objects;
import java.util.UUID;

/**
 * Persists exception audit events in a transaction independent of the failed
 * business transaction.
 *
 * <p>Without {@code REQUIRES_NEW}, an exception that marks the caller's
 * transaction rollback-only would also roll back its audit event.
 */
public class TransactionalAuditExceptionRecorder implements AuditExceptionRecorder {

    private final AuditTrail auditTrail;

    public TransactionalAuditExceptionRecorder(AuditTrail auditTrail) {
        this.auditTrail = Objects.requireNonNull(auditTrail, "auditTrail must not be null");
    }

    @Override
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void record(
            String eventType,
            UUID actorId,
            UUID targetId,
            String errorCode,
            Map<String, String> details
    ) {
        auditTrail.failure(eventType, actorId, targetId, errorCode, details);
    }
}
