package ru.safoev.audit.core;

import java.time.Instant;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;

/**
 * Audit event data before sequence and hashes are assigned.
 *
 * <p>{@code details} is a flat string map; {@code null} values are not allowed.
 * The flat map is intentional: it keeps the canonical binary
 * payload deterministic and avoids JSON canonicalization.
 */
public record AuditEventDraft(
        String eventType,
        AuditOutcome outcome,
        UUID actorId,
        UUID targetId,
        String requestId,
        String ipAddress,
        String userAgent,
        String errorCode,
        Map<String, String> details,
        Instant occurredAt
) {

    public AuditEventDraft {
        if (eventType == null || eventType.isBlank()) {
            throw new IllegalArgumentException("eventType must not be blank");
        }
        Objects.requireNonNull(outcome, "outcome must not be null");
        Objects.requireNonNull(occurredAt, "occurredAt must not be null");

        eventType = eventType.trim();
        details = details == null ? Map.of() : Map.copyOf(details);
    }
}
