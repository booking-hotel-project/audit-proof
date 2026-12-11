package ru.safoev.audit.core;

import java.time.Instant;
import java.util.UUID;

/**
 * Filter for audit event queries.
 */
public record AuditEventFilter(
        String chainId,
        String eventType,
        UUID actorId,
        UUID targetId,
        Instant from,
        Instant to,
        int page,
        int size
) {

    public AuditEventFilter {
        if (chainId == null || chainId.isBlank()) {
            throw new IllegalArgumentException("chainId must not be blank");
        }
        if (page < 0) {
            throw new IllegalArgumentException("page must be >= 0");
        }
        if (size < 1 || size > 500) {
            throw new IllegalArgumentException("size must be between 1 and 500");
        }
        if (from != null && to != null && from.isAfter(to)) {
            throw new IllegalArgumentException("from must not be after to");
        }
        eventType = eventType == null || eventType.isBlank() ? null : eventType.trim();
    }
}
