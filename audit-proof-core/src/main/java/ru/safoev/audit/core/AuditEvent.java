package ru.safoev.audit.core;

import java.time.Instant;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;

/**
 * Immutable audit event appended to a hash chain.
 *
 * <p>{@code prevHash} and {@code hash} are lowercase SHA-256 hex strings.
 * {@code details} is a flat string map; {@code null} values are not allowed.
 */
public record AuditEvent(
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

    public AuditEvent {
        Objects.requireNonNull(id, "id must not be null");
        if (chainId == null || chainId.isBlank()) {
            throw new IllegalArgumentException("chainId must not be blank");
        }
        if (sequence <= 0) {
            throw new IllegalArgumentException("sequence must be positive");
        }
        if (eventType == null || eventType.isBlank()) {
            throw new IllegalArgumentException("eventType must not be blank");
        }
        Objects.requireNonNull(outcome, "outcome must not be null");
        if (!Hashes.isSha256Hex(prevHash)) {
            throw new IllegalArgumentException("prevHash must be a 64-char SHA-256 hex string");
        }
        if (!Hashes.isSha256Hex(hash)) {
            throw new IllegalArgumentException("hash must be a 64-char SHA-256 hex string");
        }
        Objects.requireNonNull(occurredAt, "occurredAt must not be null");

        eventType = eventType.trim();
        details = details == null ? Map.of() : Map.copyOf(details);
    }
}
