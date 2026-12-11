package ru.safoev.audit.web;

import ru.safoev.audit.core.AuditCheckpoint;

import java.time.Instant;
import java.util.UUID;

/**
 * Public representation of a signed checkpoint.
 */
public record AuditCheckpointResponse(
        UUID id,
        String chainId,
        long sequence,
        String lastHash,
        String signature,
        String keyId,
        String algorithm,
        int payloadVersion,
        Instant createdAt
) {

    public static AuditCheckpointResponse from(AuditCheckpoint checkpoint) {
        return new AuditCheckpointResponse(
                checkpoint.id(),
                checkpoint.chainId(),
                checkpoint.sequence(),
                checkpoint.lastHash(),
                checkpoint.signature(),
                checkpoint.keyId(),
                checkpoint.algorithm(),
                checkpoint.payloadVersion(),
                checkpoint.createdAt()
        );
    }
}
