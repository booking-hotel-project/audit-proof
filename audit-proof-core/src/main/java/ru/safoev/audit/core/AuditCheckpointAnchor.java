package ru.safoev.audit.core;

/**
 * Optional external anchor for newly created checkpoints.
 *
 * <p>Implementations can write the checkpoint hash/id to WORM storage, a
 * transparency log, a timestamping authority or another append-only system
 * outside the audit database. Anchoring is best-effort from the scheduler's
 * point of view: a failed anchor is logged, while the checkpoint remains
 * stored and can be anchored again later.
 */
@FunctionalInterface
public interface AuditCheckpointAnchor {

    /**
     * Anchors a checkpoint externally.
     *
     * @param checkpoint checkpoint that was just persisted
     * @throws Exception when the external anchor is unavailable
     */
    void anchor(AuditCheckpoint checkpoint) throws Exception;
}
