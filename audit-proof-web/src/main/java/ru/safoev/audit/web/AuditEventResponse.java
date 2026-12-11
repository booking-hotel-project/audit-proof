package ru.safoev.audit.web;

import ru.safoev.audit.core.AuditEvent;
import ru.safoev.audit.core.AuditOutcome;

import java.time.Instant;
import java.util.Map;
import java.util.UUID;

/**
 * Public representation of an audit event.
 */
public record AuditEventResponse(
        UUID id,
        String chainId,
        long sequence,
        String eventType,
        AuditOutcome outcome,
        UUID actorId,
        UUID targetId,
        String requestId,
        String ipAddress,
        String userAgent,
        String errorCode,
        Map<String, String> details,
        String prevHash,
        String hash,
        Instant occurredAt
) {

    public static AuditEventResponse from(AuditEvent event) {
        return new AuditEventResponse(
                event.id(),
                event.chainId(),
                event.sequence(),
                event.eventType(),
                event.outcome(),
                event.actorId(),
                event.targetId(),
                event.requestId(),
                event.ipAddress(),
                event.userAgent(),
                event.errorCode(),
                event.details(),
                event.prevHash(),
                event.hash(),
                event.occurredAt()
        );
    }
}
