package ru.safoev.audit.starter;

import org.springframework.transaction.annotation.Transactional;
import ru.safoev.audit.core.AuditEvent;
import ru.safoev.audit.core.AuditTrail;

import java.util.Map;
import java.util.Objects;
import java.util.UUID;

/**
 * Transactional wrapper around the framework-agnostic trail.
 *
 * <p>The transaction is required for the JPA store: the chain row is locked
 * in {@code lockChain} and must stay locked until {@code append} commits.
 */
@Transactional
public class TransactionalAuditTrail implements AuditTrail {

    private final AuditTrail delegate;

    public TransactionalAuditTrail(AuditTrail delegate) {
        this.delegate = Objects.requireNonNull(delegate, "delegate must not be null");
    }

    @Override
    public AuditEvent success(
            String eventType,
            UUID actorId,
            UUID targetId,
            Map<String, String> details
    ) {
        return delegate.success(eventType, actorId, targetId, details);
    }

    @Override
    public AuditEvent failure(
            String eventType,
            UUID actorId,
            UUID targetId,
            String errorCode,
            Map<String, String> details
    ) {
        return delegate.failure(eventType, actorId, targetId, errorCode, details);
    }
}
