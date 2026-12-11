package ru.safoev.audit.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import java.security.Signature;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class AuditVerifierTest {

    private static final Instant NOW = Instant.parse("2026-01-01T00:00:00Z");

    private final InMemoryAuditEventStore store = new InMemoryAuditEventStore();
    private final TestKeyProvider keyProvider = TestKeyProvider.create();
    private final AtomicInteger ids = new AtomicInteger();
    private final IdGenerator idGenerator = () -> UUID.nameUUIDFromBytes(
            ("id-" + ids.incrementAndGet()).getBytes(StandardCharsets.UTF_8)
    );
    private final HashChain hashChain = new HashChain();
    private final Clock clock = Clock.fixed(NOW, ZoneOffset.UTC);

    private final DefaultAuditTrail trail = new DefaultAuditTrail(
            "default",
            store,
            hashChain,
            clock,
            idGenerator,
            AuditContextProvider.empty()
    );
    private final CheckpointService checkpointService = new CheckpointService(
            store,
            keyProvider,
            clock,
            idGenerator
    );
    private final AuditVerifier verifier = new AuditVerifier(
            store,
            hashChain,
            new CheckpointVerifier(keyProvider)
    );

    @BeforeEach
    void setUp() {
        trail.success("USER_REGISTERED", null, null, Map.of("email", "user@example.com"));
        trail.success("USER_UPDATED", null, null, Map.of("field", "name"));
    }

    @Test
    void shouldVerifyValidChain() {
        VerificationResult result = verifier.verify("default");

        assertThat(result.valid()).isTrue();
        assertThat(result.checkedEvents()).isEqualTo(2);
        assertThat(result.checkedCheckpoints()).isZero();
        assertThat(result.firstBrokenSequence()).isNull();
        assertThat(result.reason()).isNull();
    }

    @Test
    void shouldVerifyEmptyChain() {
        VerificationResult result = new AuditVerifier(
                new InMemoryAuditEventStore(),
                hashChain,
                new CheckpointVerifier(keyProvider)
        ).verify("empty");

        assertThat(result.valid()).isTrue();
        assertThat(result.checkedEvents()).isZero();
    }

    @Test
    void shouldDetectTamperedEventDetails() {
        List<AuditEvent> events = store.findAll("default");
        AuditEvent first = events.get(0);
        AuditEvent tampered = new AuditEvent(
                first.id(),
                first.chainId(),
                first.sequence(),
                first.eventType(),
                first.outcome(),
                first.actorId(),
                first.targetId(),
                first.requestId(),
                first.ipAddress(),
                first.userAgent(),
                first.errorCode(),
                Map.of("email", "hacked@example.com"),
                first.prevHash(),
                first.hash(),
                first.occurredAt()
        );

        VerificationResult result = verifierFor(List.of(tampered, events.get(1)), List.of())
                .verify("default");

        assertThat(result.valid()).isFalse();
        assertThat(result.reason()).isEqualTo(VerificationReason.HASH_MISMATCH);
        assertThat(result.firstBrokenSequence()).isEqualTo(1);
        assertThat(result.checkedEvents()).isZero();
    }

    @Test
    void shouldDetectDeletedEvent() {
        List<AuditEvent> events = store.findAll("default");

        VerificationResult result = verifierFor(List.of(events.get(1)), List.of())
                .verify("default");

        assertThat(result.valid()).isFalse();
        assertThat(result.reason()).isEqualTo(VerificationReason.SEQUENCE_MISMATCH);
        assertThat(result.firstBrokenSequence()).isEqualTo(1);
    }

    @Test
    void shouldDetectReorderedEvents() {
        List<AuditEvent> events = store.findAll("default");

        VerificationResult result = verifierFor(
                List.of(events.get(1), events.get(0)),
                List.of()
        ).verify("default");

        assertThat(result.valid()).isFalse();
        assertThat(result.reason()).isEqualTo(VerificationReason.SEQUENCE_MISMATCH);
        assertThat(result.firstBrokenSequence()).isEqualTo(1);
    }

    @Test
    void shouldVerifyValidCheckpoint() {
        checkpointService.createCheckpoint("default");

        VerificationResult result = verifier.verify("default");

        assertThat(result.valid()).isTrue();
        assertThat(result.checkedCheckpoints()).isEqualTo(1);
    }

    @Test
    void shouldDetectCheckpointSignatureTampering() {
        AuditCheckpoint checkpoint = checkpointService.createCheckpoint("default");
        AuditCheckpoint tampered = new AuditCheckpoint(
                checkpoint.id(),
                checkpoint.chainId(),
                checkpoint.sequence(),
                checkpoint.lastHash(),
                "AAAA",
                checkpoint.keyId(),
                checkpoint.createdAt()
        );

        VerificationResult result = verifierFor(
                store.findAll("default"),
                List.of(tampered)
        ).verify("default");

        assertThat(result.valid()).isFalse();
        assertThat(result.reason()).isEqualTo(VerificationReason.CHECKPOINT_SIGNATURE_INVALID);
        assertThat(result.firstBrokenSequence()).isEqualTo(checkpoint.sequence());
        assertThat(result.checkedCheckpoints()).isZero();
    }

    @Test
    void shouldDetectCheckpointHashMismatch() throws Exception {
        AuditCheckpoint mismatch = signedCheckpoint(
                "default",
                1,
                "a".repeat(64),
                NOW
        );

        VerificationResult result = verifierFor(
                store.findAll("default"),
                List.of(mismatch)
        ).verify("default");

        assertThat(result.valid()).isFalse();
        assertThat(result.reason()).isEqualTo(VerificationReason.CHECKPOINT_MISMATCH);
        assertThat(result.firstBrokenSequence()).isEqualTo(1);
    }

    @Test
    void shouldDetectFullChainRewriteAgainstCheckpoint() {
        checkpointService.createCheckpoint("default");

        InMemoryAuditEventStore rewrittenStore = new InMemoryAuditEventStore();
        DefaultAuditTrail rewrittenTrail = new DefaultAuditTrail(
                "default",
                rewrittenStore,
                hashChain,
                clock,
                idGenerator,
                AuditContextProvider.empty()
        );
        rewrittenTrail.success("USER_REGISTERED", null, null, Map.of("email", "rewritten@example.com"));
        rewrittenTrail.success("USER_UPDATED", null, null, Map.of("field", "phone"));

        VerificationResult result = verifierFor(
                rewrittenStore.findAll("default"),
                store.findCheckpoints("default")
        ).verify("default");

        assertThat(result.valid()).isFalse();
        assertThat(result.reason()).isEqualTo(VerificationReason.CHECKPOINT_MISMATCH);
        assertThat(result.firstBrokenSequence()).isEqualTo(2);
    }
    @Test
    void shouldDetectInvalidFailureMetadata() {
        List<AuditEvent> events = store.findAll("default");
        AuditEvent first = events.get(0);
        AuditEvent invalid = new AuditEvent(
                first.id(), first.chainId(), first.sequence(), first.eventType(),
                AuditOutcome.FAILURE, first.actorId(), first.targetId(), first.requestId(),
                first.ipAddress(), first.userAgent(), null, first.details(), first.prevHash(),
                first.hash(), first.occurredAt()
        );

        VerificationResult result = verifierFor(List.of(invalid, events.get(1)), List.of())
                .verify("default");

        assertThat(result.valid()).isFalse();
        assertThat(result.reason()).isEqualTo(VerificationReason.INVALID_EVENT);
    }

    @Test
    void shouldRequireCheckpointWhenConfigured() {
        VerificationResult result = new AuditVerifier(
                store, hashChain, new CheckpointVerifier(keyProvider), true
        ).verify("default");

        assertThat(result.valid()).isFalse();
        assertThat(result.reason()).isEqualTo(VerificationReason.CHECKPOINT_MISSING);
    }

    @Test
    void shouldRequireCheckpointForPrunedChainWithNoRetainedEvents() {
        List<AuditEvent> events = store.findAll("default");
        store.prune("default", 2, events.get(1).hash());

        VerificationResult result = new AuditVerifier(
                store, hashChain, new CheckpointVerifier(keyProvider), true
        ).verify("default");

        assertThat(result.valid()).isFalse();
        assertThat(result.reason()).isEqualTo(VerificationReason.CHECKPOINT_MISSING);
    }

    private AuditVerifier verifierFor(
            List<AuditEvent> events,
            List<AuditCheckpoint> checkpoints
    ) {
        return new AuditVerifier(
                new FixedStore(events, checkpoints),
                hashChain,
                new CheckpointVerifier(keyProvider)
        );
    }

    private AuditCheckpoint signedCheckpoint(
            String chainId,
            long sequence,
            String lastHash,
            Instant createdAt
    ) throws Exception {
        byte[] payload = CheckpointPayloadEncoder.encode(
                chainId,
                sequence,
                lastHash,
                keyProvider.keyId(),
                createdAt
        );
        Signature signer = Signature.getInstance("Ed25519");
        signer.initSign(keyProvider.privateKey());
        signer.update(payload);
        String signature = Base64.getEncoder().encodeToString(signer.sign());

        return new AuditCheckpoint(
                UUID.randomUUID(),
                chainId,
                sequence,
                lastHash,
                signature,
                keyProvider.keyId(),
                createdAt
        );
    }

    private static final class FixedStore implements AuditEventStore {

        private final List<AuditEvent> events;
        private final List<AuditCheckpoint> checkpoints;

        private FixedStore(List<AuditEvent> events, List<AuditCheckpoint> checkpoints) {
            this.events = events;
            this.checkpoints = checkpoints;
        }

        @Override
        public ChainState lockChain(String chainId) {
            throw new UnsupportedOperationException();
        }

        @Override
        public ChainState readChainState(String chainId) {
            return ChainState.genesis(chainId);
        }

        @Override
        public void append(AuditEvent event, ChainState newState) {
            throw new UnsupportedOperationException();
        }

        @Override
        public List<AuditEvent> findAll(String chainId) {
            return events;
        }

        @Override
        public Optional<AuditEvent> findBySequence(String chainId, long sequence) {
            return events.stream().filter(event -> event.sequence() == sequence).findFirst();
        }

        @Override
        public void saveCheckpoint(AuditCheckpoint checkpoint) {
            throw new UnsupportedOperationException();
        }

        @Override
        public List<AuditCheckpoint> findCheckpoints(String chainId) {
            return checkpoints;
        }
    }
}
