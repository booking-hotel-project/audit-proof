package ru.safoev.audit.core;

import java.util.Comparator;
import java.util.List;
import java.util.Objects;

/**
 * Safely archives and prunes a prefix of a chain.
 *
 * <p>A prune requires a signed checkpoint exactly at the last pruned sequence.
 * The chain is fully verified before anything is archived or removed. The
 * archive is written before the live store is pruned; implementations should
 * be idempotent because a prune failure can cause a retry.
 */
public final class AuditRetentionService {

    private final AuditEventStore store;
    private final AuditArchive archive;
    private final CheckpointVerifier checkpointVerifier;

    public AuditRetentionService(
            AuditEventStore store,
            AuditArchive archive,
            CheckpointVerifier checkpointVerifier
    ) {
        this.store = Objects.requireNonNull(store, "store must not be null");
        this.archive = Objects.requireNonNull(archive, "archive must not be null");
        this.checkpointVerifier = Objects.requireNonNull(
                checkpointVerifier,
                "checkpointVerifier must not be null"
        );
    }

    /**
     * Archives and removes events up to {@code throughSequence}.
     *
     * @param chainId         chain identifier
     * @param throughSequence last sequence to archive/remove
     * @return retention result
     */
    public RetentionResult prune(String chainId, long throughSequence) {
        if (chainId == null || chainId.isBlank()) {
            throw new IllegalArgumentException("chainId must not be blank");
        }
        if (throughSequence <= 0) {
            throw new IllegalArgumentException("throughSequence must be positive");
        }

        RetentionState retention = store.retentionState(chainId);
        if (throughSequence <= retention.firstSequence()) {
            throw new IllegalArgumentException(
                    "throughSequence must be greater than the current retention floor "
                            + retention.firstSequence()
            );
        }

        VerificationResult verification = new AuditVerifier(
                store,
                new HashChain(),
                checkpointVerifier
        ).verify(chainId);
        if (!verification.valid()) {
            throw new IllegalStateException(
                    "Cannot prune an invalid chain: " + verification.reason()
                            + " at sequence " + verification.firstBrokenSequence()
            );
        }

        AuditCheckpoint checkpoint = store.findCheckpoints(chainId).stream()
                .filter(candidate -> candidate.sequence() == throughSequence)
                .max(Comparator.comparing(AuditCheckpoint::createdAt))
                .orElseThrow(() -> new IllegalStateException(
                        "A signed checkpoint at sequence " + throughSequence + " is required for retention"
                ));
        if (!checkpointVerifier.verify(checkpoint)) {
            throw new IllegalStateException("Retention checkpoint signature is invalid");
        }

        List<AuditEvent> segment = store.findAll(chainId).stream()
                .filter(event -> event.sequence() <= throughSequence)
                .toList();
        if (segment.isEmpty() || segment.get(segment.size() - 1).sequence() != throughSequence) {
            throw new IllegalStateException(
                    "Cannot archive a contiguous segment ending at sequence " + throughSequence
            );
        }

        archive.archive(chainId, List.copyOf(segment), checkpoint);
        store.prune(chainId, throughSequence, checkpoint.lastHash());

        return new RetentionResult(
                chainId,
                throughSequence,
                checkpoint.lastHash(),
                segment.size(),
                checkpoint
        );
    }
}
