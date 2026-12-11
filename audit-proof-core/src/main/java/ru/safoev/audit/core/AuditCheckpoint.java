package ru.safoev.audit.core;

import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

/**
 * Signed checkpoint of a chain head.
 *
 * <p>A checkpoint proves that a chain had a given sequence/hash at a point
 * in time. The signature is Base64-encoded over the canonical checkpoint
 * payload. Legacy Ed25519 checkpoints use payload version 1; new checkpoints
 * bind the algorithm id into the signed payload with version 2.
 */
public record AuditCheckpoint(
        UUID id,
        String chainId,
        long sequence,
        String lastHash,
        String signature,
        String keyId,
        Instant createdAt,
        String algorithm,
        int payloadVersion
) {

    public AuditCheckpoint(
            UUID id,
            String chainId,
            long sequence,
            String lastHash,
            String signature,
            String keyId,
            Instant createdAt
    ) {
        this(id, chainId, sequence, lastHash, signature, keyId, createdAt,
                AuditSignatureAlgorithm.ED25519.id(), 1);
    }

    public AuditCheckpoint {
        Objects.requireNonNull(id, "id must not be null");
        if (chainId == null || chainId.isBlank()) {
            throw new IllegalArgumentException("chainId must not be blank");
        }
        if (sequence < 0) {
            throw new IllegalArgumentException("sequence must be >= 0");
        }
        if (!Hashes.isSha256Hex(lastHash)) {
            throw new IllegalArgumentException("lastHash must be a 64-char SHA-256 hex string");
        }
        if (signature == null || signature.isBlank()) {
            throw new IllegalArgumentException("signature must not be blank");
        }
        if (keyId == null || keyId.isBlank()) {
            throw new IllegalArgumentException("keyId must not be blank");
        }
        Objects.requireNonNull(createdAt, "createdAt must not be null");
        if (algorithm == null || algorithm.isBlank()) {
            throw new IllegalArgumentException("algorithm must not be blank");
        }
        if (payloadVersion < 1) {
            throw new IllegalArgumentException("payloadVersion must be >= 1");
        }
    }
}
