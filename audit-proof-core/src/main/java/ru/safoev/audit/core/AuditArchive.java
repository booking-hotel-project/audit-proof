package ru.safoev.audit.core;

import java.util.List;

/**
 * Archives a chain segment before retention removes it from the live store.
 *
 * <p>Implementations should write to WORM/object storage and be idempotent:
 * if a later prune fails, the same segment may be archived again.
 */
@FunctionalInterface
public interface AuditArchive {

    /**
     * Archives events and the checkpoint that covers the last archived event.
     *
     * @param chainId    chain identifier
     * @param events     contiguous archived events, ordered by sequence
     * @param checkpoint signed checkpoint at the last archived sequence
     */
    void archive(String chainId, List<AuditEvent> events, AuditCheckpoint checkpoint);
}
