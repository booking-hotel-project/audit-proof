package ru.safoev.audit.core;

import java.time.Clock;
import java.time.temporal.ChronoUnit;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;

/**
 * Default append-only audit trail.
 *
 * <p>Thread safety and transactional atomicity are delegated to
 * {@link AuditEventStore#lockChain(String)} and
 * {@link AuditEventStore#append(AuditEvent, ChainState)}. Details are
 * sanitized before hashing, so masked values become part of the chain.
 */
public final class DefaultAuditTrail implements AuditTrail {

    private final String chainId;
    private final AuditEventStore store;
    private final HashChain hashChain;
    private final Clock clock;
    private final IdGenerator idGenerator;
    private final AuditContextProvider contextProvider;
    private final AuditDetailsSanitizer detailsSanitizer;

    public DefaultAuditTrail(String chainId, AuditEventStore store) {
        this(
                chainId,
                store,
                new HashChain(),
                Clock.systemUTC(),
                IdGenerator.random(),
                AuditContextProvider.empty(),
                AuditDetailsSanitizer.identity()
        );
    }

    public DefaultAuditTrail(
            String chainId,
            AuditEventStore store,
            HashChain hashChain,
            Clock clock,
            IdGenerator idGenerator,
            AuditContextProvider contextProvider
    ) {
        this(
                chainId,
                store,
                hashChain,
                clock,
                idGenerator,
                contextProvider,
                AuditDetailsSanitizer.identity()
        );
    }

    public DefaultAuditTrail(
            String chainId,
            AuditEventStore store,
            HashChain hashChain,
            Clock clock,
            IdGenerator idGenerator,
            AuditContextProvider contextProvider,
            AuditDetailsSanitizer detailsSanitizer
    ) {
        if (chainId == null || chainId.isBlank()) {
            throw new IllegalArgumentException("chainId must not be blank");
        }
        this.chainId = chainId;
        this.store = Objects.requireNonNull(store, "store must not be null");
        this.hashChain = Objects.requireNonNull(hashChain, "hashChain must not be null");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
        this.idGenerator = Objects.requireNonNull(idGenerator, "idGenerator must not be null");
        this.contextProvider = Objects.requireNonNull(contextProvider, "contextProvider must not be null");
        this.detailsSanitizer = Objects.requireNonNull(detailsSanitizer, "detailsSanitizer must not be null");
    }

    @Override
    public AuditEvent success(
            String eventType,
            UUID actorId,
            UUID targetId,
            Map<String, String> details
    ) {
        return append(eventType, AuditOutcome.SUCCESS, actorId, targetId, null, details);
    }

    @Override
    public AuditEvent failure(
            String eventType,
            UUID actorId,
            UUID targetId,
            String errorCode,
            Map<String, String> details
    ) {
        if (errorCode == null || errorCode.isBlank()) {
            throw new IllegalArgumentException("errorCode must not be blank for failure");
        }
        return append(eventType, AuditOutcome.FAILURE, actorId, targetId, errorCode, details);
    }

    private AuditEvent append(
            String eventType,
            AuditOutcome outcome,
            UUID actorId,
            UUID targetId,
            String errorCode,
            Map<String, String> details
    ) {
        ChainState state = Objects.requireNonNull(
                store.lockChain(chainId),
                "store.lockChain must not return null"
        );
        if (!chainId.equals(state.chainId())) {
            throw new IllegalStateException("store returned a chain state for another chain");
        }
        long sequence = state.lastSequence() + 1;

        AuditContext context = contextProvider.current();
        if (context == null) {
            context = AuditContext.empty();
        }

        Map<String, String> rawDetails = details == null ? Map.of() : details;
        Map<String, String> sanitizedDetails = detailsSanitizer.sanitize(rawDetails);
        if (sanitizedDetails == null) {
            sanitizedDetails = Map.of();
        }

        AuditEventDraft draft = new AuditEventDraft(
                eventType,
                outcome,
                actorId,
                targetId,
                context.requestId(),
                context.ipAddress(),
                context.userAgent(),
                errorCode,
                sanitizedDetails,
                clock.instant().truncatedTo(ChronoUnit.MICROS)
        );

        String hash = hashChain.computeHash(chainId, sequence, state.lastHash(), draft);

        AuditEvent event = new AuditEvent(
                idGenerator.nextId(),
                chainId,
                sequence,
                draft.eventType(),
                draft.outcome(),
                draft.actorId(),
                draft.targetId(),
                draft.requestId(),
                draft.ipAddress(),
                draft.userAgent(),
                draft.errorCode(),
                draft.details(),
                state.lastHash(),
                hash,
                draft.occurredAt()
        );

        store.append(event, new ChainState(chainId, sequence, hash));
        return event;
    }
}
