package ru.safoev.audit.core;

/**
 * Result of a retention/prune operation.
 */
public record RetentionResult(
        String chainId,
        long firstSequence,
        String firstHash,
        int archivedEvents,
        AuditCheckpoint checkpoint
) {

    public RetentionResult {
        if (chainId == null || chainId.isBlank()) {
            throw new IllegalArgumentException("chainId must not be blank");
        }
        if (firstSequence < 0) {
            throw new IllegalArgumentException("firstSequence must be >= 0");
        }
        if (!Hashes.isSha256Hex(firstHash)) {
            throw new IllegalArgumentException("firstHash must be a 64-char SHA-256 hex string");
        }
        if (archivedEvents < 0) {
            throw new IllegalArgumentException("archivedEvents must be >= 0");
        }
        if (checkpoint == null) {
            throw new IllegalArgumentException("checkpoint must not be null");
        }
    }
}
