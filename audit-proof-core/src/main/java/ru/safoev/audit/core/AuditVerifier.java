package ru.safoev.audit.core;

import java.util.List;
import java.util.Objects;

/**
 * Verifies event hash chains and, optionally, signed checkpoints.
 *
 * <p>Verification starts at the chain's retention floor. Events below the
 * floor are expected to be archived; checkpoints below the floor are still
 * signature-checked. Without a {@link CheckpointVerifier} only event hashes
 * are checked. When {@code requireCheckpoint} is enabled, a chain with
 * history (events or a retention floor) and no suitable checkpoint is
 * invalid. For production use, always provide a checkpoint verifier: an
 * attacker with database access can otherwise recompute the whole chain.
 */
public class AuditVerifier {

    private final AuditEventStore store;
    private final HashChain hashChain;
    private final CheckpointVerifier checkpointVerifier;
    private final boolean requireCheckpoint;

    public AuditVerifier(AuditEventStore store, HashChain hashChain) {
        this(store, hashChain, null, false);
    }

    public AuditVerifier(
            AuditEventStore store,
            HashChain hashChain,
            CheckpointVerifier checkpointVerifier
    ) {
        this(store, hashChain, checkpointVerifier, false);
    }

    public AuditVerifier(
            AuditEventStore store,
            HashChain hashChain,
            CheckpointVerifier checkpointVerifier,
            boolean requireCheckpoint
    ) {
        if (requireCheckpoint && checkpointVerifier == null) {
            throw new IllegalArgumentException("requireCheckpoint needs a CheckpointVerifier");
        }
        this.store = Objects.requireNonNull(store, "store must not be null");
        this.hashChain = Objects.requireNonNull(hashChain, "hashChain must not be null");
        this.checkpointVerifier = checkpointVerifier;
        this.requireCheckpoint = requireCheckpoint;
    }

    public VerificationResult verify(String chainId) {
        if (chainId == null || chainId.isBlank()) {
            throw new IllegalArgumentException("chainId must not be blank");
        }

        RetentionState retention = store.retentionState(chainId);
        List<AuditCheckpoint> checkpoints = checkpointVerifier == null
                ? List.of()
                : store.findCheckpoints(chainId);
        List<AuditEvent> events = store.findAll(chainId);
        String expectedPrevHash = retention.firstHash();
        long expectedSequence = retention.firstSequence() + 1;
        long checkedEvents = 0;

        for (AuditEvent event : events) {
            if (event == null || !chainId.equals(event.chainId())) {
                return VerificationResult.invalid(
                        chainId, checkedEvents, expectedSequence, VerificationReason.INVALID_EVENT);
            }
            if (event.sequence() != expectedSequence) {
                return VerificationResult.invalid(
                        chainId, checkedEvents, expectedSequence, VerificationReason.SEQUENCE_MISMATCH);
            }
            if (!expectedPrevHash.equals(event.prevHash())) {
                return VerificationResult.invalid(
                        chainId, checkedEvents, expectedSequence, VerificationReason.PREV_HASH_MISMATCH);
            }
            if (event.outcome() == AuditOutcome.FAILURE
                    && (event.errorCode() == null || event.errorCode().isBlank())) {
                return VerificationResult.invalid(
                        chainId, checkedEvents, expectedSequence, VerificationReason.INVALID_EVENT);
            }
            if (event.outcome() == AuditOutcome.SUCCESS && event.errorCode() != null) {
                return VerificationResult.invalid(
                        chainId, checkedEvents, expectedSequence, VerificationReason.INVALID_EVENT);
            }

            String expectedHash = hashChain.computeHash(event);
            if (!expectedHash.equals(event.hash())) {
                return VerificationResult.invalid(
                        chainId, checkedEvents, expectedSequence, VerificationReason.HASH_MISMATCH);
            }

            expectedPrevHash = event.hash();
            expectedSequence++;
            checkedEvents++;
        }

        if (requireCheckpoint && (!events.isEmpty() || retention.firstSequence() > 0)) {
            long minimumAnchor = Math.max(1, retention.firstSequence());
            boolean anchored = checkpoints.stream()
                    .anyMatch(checkpoint -> checkpoint != null
                            && checkpoint.sequence() >= minimumAnchor);
            if (!anchored) {
                return VerificationResult.invalid(
                        chainId,
                        checkedEvents,
                        checkedEvents + 1,
                        VerificationReason.CHECKPOINT_MISSING
                );
            }
        }

        CheckpointVerification checkpointVerification = verifyCheckpoints(
                checkpoints, events, retention
        );
        if (!checkpointVerification.valid()) {
            return VerificationResult.invalid(
                    chainId,
                    checkedEvents,
                    checkpointVerification.checkedCheckpoints(),
                    checkpointVerification.brokenSequence(),
                    checkpointVerification.reason()
            );
        }

        return VerificationResult.valid(
                chainId,
                checkedEvents,
                checkpointVerification.checkedCheckpoints()
        );
    }

    private CheckpointVerification verifyCheckpoints(
            List<AuditCheckpoint> checkpoints,
            List<AuditEvent> events,
            RetentionState retention
    ) {
        if (checkpointVerifier == null) {
            return CheckpointVerification.valid(0);
        }

        long firstSequence = retention.firstSequence();
        long lastRetainedSequence = firstSequence + events.size();
        long checkedCheckpoints = 0;

        for (AuditCheckpoint checkpoint : checkpoints) {
            if (!checkpointVerifier.verify(checkpoint)) {
                return CheckpointVerification.invalid(
                        checkedCheckpoints,
                        checkpoint.sequence(),
                        VerificationReason.CHECKPOINT_SIGNATURE_INVALID
                );
            }

            if (checkpoint.sequence() > lastRetainedSequence) {
                return CheckpointVerification.invalid(
                        checkedCheckpoints,
                        checkpoint.sequence(),
                        VerificationReason.CHECKPOINT_MISMATCH
                );
            }

            if (checkpoint.sequence() == firstSequence) {
                if (!retention.firstHash().equals(checkpoint.lastHash())) {
                    return CheckpointVerification.invalid(
                            checkedCheckpoints,
                            checkpoint.sequence(),
                            VerificationReason.CHECKPOINT_MISMATCH
                    );
                }
            } else if (checkpoint.sequence() > firstSequence) {
                AuditEvent event = events.get(Math.toIntExact(
                        checkpoint.sequence() - firstSequence - 1
                ));
                if (!event.hash().equals(checkpoint.lastHash())) {
                    return CheckpointVerification.invalid(
                            checkedCheckpoints,
                            checkpoint.sequence(),
                            VerificationReason.CHECKPOINT_MISMATCH
                    );
                }
            }
            // Checkpoints below the retention floor are signature-checked only:
            // their events are in the archive, not in the live store.

            checkedCheckpoints++;
        }

        return CheckpointVerification.valid(checkedCheckpoints);
    }

    private record CheckpointVerification(
            boolean valid,
            long checkedCheckpoints,
            long brokenSequence,
            VerificationReason reason
    ) {

        static CheckpointVerification valid(long checkedCheckpoints) {
            return new CheckpointVerification(true, checkedCheckpoints, 0, null);
        }

        static CheckpointVerification invalid(
                long checkedCheckpoints,
                long brokenSequence,
                VerificationReason reason
        ) {
            return new CheckpointVerification(false, checkedCheckpoints, brokenSequence, reason);
        }
    }
}
