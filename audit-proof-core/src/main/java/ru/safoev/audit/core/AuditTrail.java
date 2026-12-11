package ru.safoev.audit.core;

import java.util.Map;
import java.util.UUID;

/**
 * Public API for appending audit events.
 */
public interface AuditTrail {

    /**
     * Records a successful event.
     *
     * @param eventType application-defined event type
     * @param actorId   actor user id, may be {@code null}
     * @param targetId  target user id, may be {@code null}
     * @param details   flat string details, may be {@code null}
     * @return the appended event
     */
    AuditEvent success(
            String eventType,
            UUID actorId,
            UUID targetId,
            Map<String, String> details
    );

    /**
     * Records a failed event.
     *
     * @param eventType application-defined event type
     * @param actorId   actor user id, may be {@code null}
     * @param targetId  target user id, may be {@code null}
     * @param errorCode machine-readable error code, must not be blank
     * @param details   flat string details, may be {@code null}
     * @return the appended event
     */
    AuditEvent failure(
            String eventType,
            UUID actorId,
            UUID targetId,
            String errorCode,
            Map<String, String> details
    );
}
