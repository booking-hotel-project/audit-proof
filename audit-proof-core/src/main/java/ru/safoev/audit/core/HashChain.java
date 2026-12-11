package ru.safoev.audit.core;

import java.util.Objects;

/**
 * Computes SHA-256 over the canonical payload, binding the event to its
 * chain, sequence and previous hash.
 */
public final class HashChain {

    public static final String GENESIS_HASH = ChainState.GENESIS_HASH;

    public String computeHash(
            String chainId,
            long sequence,
            String prevHash,
            AuditEventDraft draft
    ) {
        byte[] payload = CanonicalPayloadEncoder.encode(chainId, sequence, prevHash, draft);
        return Hashes.sha256Hex(payload);
    }

    public String computeHash(AuditEvent event) {
        Objects.requireNonNull(event, "event must not be null");

        AuditEventDraft draft = new AuditEventDraft(
                event.eventType(),
                event.outcome(),
                event.actorId(),
                event.targetId(),
                event.requestId(),
                event.ipAddress(),
                event.userAgent(),
                event.errorCode(),
                event.details(),
                event.occurredAt()
        );

        return computeHash(event.chainId(), event.sequence(), event.prevHash(), draft);
    }
}
