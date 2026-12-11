package ru.safoev.audit.core;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * In-memory store for tests and demos.
 *
 * <p>It is not a production store: there is no transaction manager and no
 * real lock between {@code lockChain} and {@code append}. A persistent store
 * must implement the same SPI with transactional locking.
 */
public final class InMemoryAuditEventStore implements AuditEventStore {

    private final Map<String, List<AuditEvent>> events = new HashMap<>();
    private final Map<String, List<AuditCheckpoint>> checkpoints = new HashMap<>();
    private final Map<String, ChainState> states = new HashMap<>();
    private final Map<String, RetentionState> retention = new HashMap<>();

    @Override
    public synchronized ChainState lockChain(String chainId) {
        if (chainId == null || chainId.isBlank()) {
            throw new IllegalArgumentException("chainId must not be blank");
        }
        return states.getOrDefault(chainId, ChainState.genesis(chainId));
    }

    @Override
    public synchronized ChainState readChainState(String chainId) {
        if (chainId == null || chainId.isBlank()) {
            throw new IllegalArgumentException("chainId must not be blank");
        }
        return states.getOrDefault(chainId, ChainState.genesis(chainId));
    }

    @Override
    public synchronized void append(AuditEvent event, ChainState newState) {
        ChainState current = states.getOrDefault(event.chainId(), ChainState.genesis(event.chainId()));

        if (event.sequence() != current.lastSequence() + 1) {
            throw new IllegalStateException("Unexpected sequence: " + event.sequence());
        }
        if (!event.prevHash().equals(current.lastHash())) {
            throw new IllegalStateException("prevHash does not match current chain head");
        }
        if (newState.lastSequence() != event.sequence()
                || !newState.lastHash().equals(event.hash())) {
            throw new IllegalStateException("newState does not match appended event");
        }

        events.computeIfAbsent(event.chainId(), ignored -> new ArrayList<>()).add(event);
        states.put(event.chainId(), newState);
    }

    @Override
    public synchronized List<AuditEvent> findAll(String chainId) {
        return List.copyOf(events.getOrDefault(chainId, List.of()));
    }

    @Override
    public synchronized Optional<AuditEvent> findBySequence(String chainId, long sequence) {
        return events.getOrDefault(chainId, List.of()).stream()
                .filter(event -> event.sequence() == sequence)
                .findFirst();
    }

    @Override
    public synchronized void saveCheckpoint(AuditCheckpoint checkpoint) {
        checkpoints.computeIfAbsent(checkpoint.chainId(), ignored -> new ArrayList<>())
                .add(checkpoint);
    }

    @Override
    public synchronized List<AuditCheckpoint> findCheckpoints(String chainId) {
        return checkpoints.getOrDefault(chainId, List.of()).stream()
                .sorted(Comparator.comparingLong(AuditCheckpoint::sequence)
                        .thenComparing(AuditCheckpoint::createdAt))
                .toList();
    }

    @Override
    public synchronized RetentionState retentionState(String chainId) {
        if (chainId == null || chainId.isBlank()) {
            throw new IllegalArgumentException("chainId must not be blank");
        }
        return retention.getOrDefault(chainId, RetentionState.genesis(chainId));
    }

    @Override
    public synchronized void prune(String chainId, long throughSequence, String throughHash) {
        RetentionState current = retentionState(chainId);
        if (throughSequence <= current.firstSequence()) {
            throw new IllegalArgumentException("throughSequence must advance the retention floor");
        }
        List<AuditEvent> chainEvents = events.getOrDefault(chainId, List.of());
        AuditEvent last = chainEvents.stream()
                .filter(event -> event.sequence() == throughSequence)
                .findFirst()
                .orElseThrow(() -> new IllegalArgumentException("No event at sequence " + throughSequence));
        if (!last.hash().equals(throughHash)) {
            throw new IllegalArgumentException("throughHash does not match the retention boundary");
        }

        chainEvents.removeIf(event -> event.sequence() <= throughSequence);
        retention.put(chainId, new RetentionState(chainId, throughSequence, throughHash));
    }
}
