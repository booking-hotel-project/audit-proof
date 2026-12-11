package ru.safoev.audit.jpa;

import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.transaction.annotation.Transactional;
import ru.safoev.audit.core.AuditCheckpoint;
import ru.safoev.audit.core.AuditEvent;
import ru.safoev.audit.core.AuditEventStore;
import ru.safoev.audit.core.ChainState;
import ru.safoev.audit.core.RetentionState;

import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * JPA-backed audit store.
 *
 * <p>{@link #lockChain(String)} must be called inside a transaction and is
 * followed by {@link #append(AuditEvent, ChainState)} in the same transaction.
 * The Spring Boot starter wraps the trail in a transactional proxy, so callers
 * normally do not need to manage this themselves.
 */
public class JpaAuditEventStore implements AuditEventStore {

    private final AuditEventJpaRepository eventRepository;
    private final AuditChainJpaRepository chainRepository;
    private final AuditCheckpointJpaRepository checkpointRepository;
    private final AuditEventMapper mapper;

    public JpaAuditEventStore(
            AuditEventJpaRepository eventRepository,
            AuditChainJpaRepository chainRepository,
            AuditCheckpointJpaRepository checkpointRepository,
            AuditEventMapper mapper
    ) {
        this.eventRepository = Objects.requireNonNull(eventRepository, "eventRepository must not be null");
        this.chainRepository = Objects.requireNonNull(chainRepository, "chainRepository must not be null");
        this.checkpointRepository = Objects.requireNonNull(
                checkpointRepository,
                "checkpointRepository must not be null"
        );
        this.mapper = Objects.requireNonNull(mapper, "mapper must not be null");
    }

    @Override
    public ChainState lockChain(String chainId) {
        requireChainId(chainId);

        Optional<AuditChainEntity> existing = chainRepository.findForUpdate(chainId);
        if (existing.isPresent()) {
            return toState(existing.get());
        }

        AuditChainEntity created = new AuditChainEntity(chainId, 0, ChainState.GENESIS_HASH);
        try {
            chainRepository.saveAndFlush(created);
            return toState(created);
        } catch (DataIntegrityViolationException e) {
            throw new IllegalStateException(
                    "Audit chain '" + chainId + "' was created concurrently; retry the append",
                    e
            );
        }
    }

    @Override
    public ChainState readChainState(String chainId) {
        requireChainId(chainId);
        return chainRepository.findById(chainId)
                .map(this::toState)
                .orElseGet(() -> ChainState.genesis(chainId));
    }

    @Override
    public void append(AuditEvent event, ChainState newState) {
        Objects.requireNonNull(event, "event must not be null");
        Objects.requireNonNull(newState, "newState must not be null");
        if (!event.chainId().equals(newState.chainId())) {
            throw new IllegalArgumentException("event and newState chain ids differ");
        }
        if (event.sequence() != newState.lastSequence() || !event.hash().equals(newState.lastHash())) {
            throw new IllegalArgumentException("newState must describe the appended event");
        }

        AuditChainEntity chain = chainRepository.findById(event.chainId())
                .orElseThrow(() -> new IllegalStateException(
                        "Audit chain '" + event.chainId() + "' was not locked before append"
                ));

        if (chain.getLastSequence() + 1 != event.sequence()) {
            throw new IllegalStateException(
                    "Audit chain '" + event.chainId() + "' sequence conflict: expected "
                            + (chain.getLastSequence() + 1) + " but got " + event.sequence()
            );
        }
        if (!chain.getLastHash().equals(event.prevHash())) {
            throw new IllegalStateException(
                    "Audit chain '" + event.chainId() + "' previous hash mismatch"
            );
        }

        eventRepository.save(mapper.toEntity(event));
        chain.advance(newState.lastSequence(), newState.lastHash());
        chainRepository.save(chain);
    }

    @Override
    public List<AuditEvent> findAll(String chainId) {
        requireChainId(chainId);
        return eventRepository.findByChainIdOrderBySequenceAsc(chainId)
                .stream()
                .map(mapper::toDomain)
                .toList();
    }

    @Override
    public Optional<AuditEvent> findBySequence(String chainId, long sequence) {
        requireChainId(chainId);
        return eventRepository.findByChainIdAndSequence(chainId, sequence)
                .map(mapper::toDomain);
    }

    @Override
    public void saveCheckpoint(AuditCheckpoint checkpoint) {
        checkpointRepository.save(mapper.toEntity(Objects.requireNonNull(
                checkpoint,
                "checkpoint must not be null"
        )));
    }

    @Override
    public List<AuditCheckpoint> findCheckpoints(String chainId) {
        requireChainId(chainId);
        return checkpointRepository.findByChainIdOrderBySequenceAscCreatedAtAsc(chainId)
                .stream()
                .map(mapper::toDomain)
                .toList();
    }

    /**
     * Creates the configured chain row if it does not exist.
     *
     * <p>The starter calls this at startup so the first append does not have
     * to race another instance to create the chain.
     *
     * @param chainId chain identifier
     */
    public void ensureChain(String chainId) {
        requireChainId(chainId);
        if (chainRepository.existsById(chainId)) {
            return;
        }
        try {
            chainRepository.saveAndFlush(new AuditChainEntity(chainId, 0, ChainState.GENESIS_HASH));
        } catch (DataIntegrityViolationException e) {
            if (!chainRepository.existsById(chainId)) {
                throw e;
            }
        }
    }

    private ChainState toState(AuditChainEntity entity) {
        return new ChainState(entity.getChainId(), entity.getLastSequence(), entity.getLastHash());
    }

    private static void requireChainId(String chainId) {
        if (chainId == null || chainId.isBlank()) {
            throw new IllegalArgumentException("chainId must not be blank");
        }
    }

    @Override
    public RetentionState retentionState(String chainId) {
        requireChainId(chainId);
        return chainRepository.findById(chainId)
                .map(chain -> new RetentionState(
                        chainId, chain.getFirstSequence(), chain.getFirstHash()
                ))
                .orElseGet(() -> RetentionState.genesis(chainId));
    }

    @Override
    @Transactional
    public void prune(String chainId, long throughSequence, String throughHash) {
        requireChainId(chainId);
        if (throughSequence <= 0) {
            throw new IllegalArgumentException("throughSequence must be positive");
        }
        AuditChainEntity chain = chainRepository.findForUpdate(chainId)
                .orElseThrow(() -> new IllegalStateException("Audit chain not found: " + chainId));
        if (throughSequence <= chain.getFirstSequence()) {
            throw new IllegalArgumentException("throughSequence must advance the retention floor");
        }
        if (throughSequence > chain.getLastSequence()) {
            throw new IllegalArgumentException("throughSequence is beyond the chain head");
        }
        AuditEventEntity last = eventRepository.findByChainIdAndSequence(chainId, throughSequence)
                .orElseThrow(() -> new IllegalArgumentException("No event at sequence " + throughSequence));
        if (!last.getHash().equals(throughHash)) {
            throw new IllegalArgumentException("throughHash does not match the event at the retention boundary");
        }
        eventRepository.deleteThroughSequence(chainId, throughSequence);
        chain.retainThrough(throughSequence, throughHash);
        chainRepository.save(chain);
    }

}
