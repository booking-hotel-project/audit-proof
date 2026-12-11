package ru.safoev.audit.core;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.Objects;
import java.util.Optional;

/**
 * Creates signed checkpoints of the current chain head.
 *
 * <p>Checkpoint creation is explicit. Scheduling belongs to the integration
 * layer (Spring Boot starter or a background job); retention is handled by
 * {@link AuditRetentionService}.
 */
public final class CheckpointService {

    private final AuditEventStore store;
    private final AuditSigner signer;
    private final Clock clock;
    private final IdGenerator idGenerator;

    public CheckpointService(
            AuditEventStore store,
            AuditSigner signer,
            Clock clock,
            IdGenerator idGenerator
    ) {
        this.store = Objects.requireNonNull(store, "store must not be null");
        this.signer = Objects.requireNonNull(signer, "signer must not be null");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
        this.idGenerator = Objects.requireNonNull(idGenerator, "idGenerator must not be null");
    }

    public CheckpointService(
            AuditEventStore store,
            AuditKeyProvider keyProvider,
            Clock clock,
            IdGenerator idGenerator
    ) {
        this(store, (AuditSigner) keyProvider, clock, idGenerator);
    }

    public AuditCheckpoint createCheckpoint(String chainId) {
        return createCheckpoint(chainId, store.readChainState(chainId));
    }

    /**
     * Creates a checkpoint only when the chain has events and the current head
     * is not already checkpointed.
     *
     * <p>This is useful for schedulers: an empty chain and an unchanged head are
     * normal conditions, not errors.
     *
     * @param chainId chain identifier
     * @return checkpoint, or empty when there is nothing new to checkpoint
     */
    public Optional<AuditCheckpoint> createCheckpointIfPresent(String chainId) {
        ChainState state = store.readChainState(chainId);
        if (state.lastSequence() > 0) {
            boolean headAlreadyCheckpointed = store.findCheckpoints(chainId).stream()
                    .anyMatch(checkpoint -> checkpoint.sequence() == state.lastSequence()
                            && checkpoint.lastHash().equals(state.lastHash()));
            if (headAlreadyCheckpointed) {
                return Optional.empty();
            }
        }
        if (state.lastSequence() == 0) {
            return Optional.empty();
        }
        return Optional.of(createCheckpoint(chainId, state));
    }

    private AuditCheckpoint createCheckpoint(String chainId, ChainState state) {
        if (state.lastSequence() == 0) {
            throw new IllegalStateException("Cannot create a checkpoint for an empty chain");
        }

        Instant now = clock.instant().truncatedTo(ChronoUnit.MICROS);
        String keyId = signer.keyId();
        String algorithm = AuditSignatureAlgorithm.fromId(signer.algorithm()).id();

        byte[] payload = CheckpointPayloadEncoder.encodeV2(
                chainId,
                state.lastSequence(),
                state.lastHash(),
                keyId,
                algorithm,
                now
        );
        String signature = Base64.getEncoder().encodeToString(signer.sign(payload));

        AuditCheckpoint checkpoint = new AuditCheckpoint(
                idGenerator.nextId(),
                chainId,
                state.lastSequence(),
                state.lastHash(),
                signature,
                keyId,
                now,
                algorithm,
                2
        );
        store.saveCheckpoint(checkpoint);
        return checkpoint;
    }
}
