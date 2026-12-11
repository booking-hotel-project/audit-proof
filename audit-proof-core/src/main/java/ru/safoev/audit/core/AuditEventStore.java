package ru.safoev.audit.core;

import java.util.List;
import java.util.Optional;

/**
 * Storage SPI for append-only audit chains.
 *
 * <p>Implementations must make {@link #lockChain(String)} and
 * {@link #append(AuditEvent, ChainState)} atomic: appends to the same chain
 * must be serialized, for example with {@code SELECT ... FOR UPDATE}.
 */
public interface AuditEventStore {

    /**
     * Returns the current chain state and locks the chain until
     * {@link #append(AuditEvent, ChainState)} is called.
     * Creates a genesis state when the chain does not exist yet.
     *
     * @param chainId chain identifier
     * @return current chain state
     */
    ChainState lockChain(String chainId);

    /**
     * Reads the current chain state without locking.
     *
     * @param chainId chain identifier
     * @return current chain state or genesis state
     */
    ChainState readChainState(String chainId);

    /**
     * Persists the event and advances the chain state atomically.
     *
     * @param event    event to append
     * @param newState new chain head
     */
    void append(AuditEvent event, ChainState newState);

    /**
     * @param chainId chain identifier
     * @return all events ordered by sequence
     */
    List<AuditEvent> findAll(String chainId);

    Optional<AuditEvent> findBySequence(String chainId, long sequence);

    void saveCheckpoint(AuditCheckpoint checkpoint);

    /**
     * @param chainId chain identifier
     * @return checkpoints ordered by sequence ascending
     */
    List<AuditCheckpoint> findCheckpoints(String chainId);

    /**
     * Returns the retention floor. Stores that do not support retention return
     * genesis.
     *
     * @param chainId chain identifier
     * @return retention floor
     */
    default RetentionState retentionState(String chainId) {
        if (chainId == null || chainId.isBlank()) {
            throw new IllegalArgumentException("chainId must not be blank");
        }
        return RetentionState.genesis(chainId);
    }

    /**
     * Removes events up to {@code throughSequence} and advances the retention
     * floor to {@code throughHash}.
     *
     * @param chainId        chain identifier
     * @param throughSequence last removed sequence
     * @param throughHash     hash of the last removed event
     */
    default void prune(String chainId, long throughSequence, String throughHash) {
        throw new UnsupportedOperationException("This audit store does not support retention");
    }
}
