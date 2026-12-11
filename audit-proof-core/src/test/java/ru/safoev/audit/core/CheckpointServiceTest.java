package ru.safoev.audit.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class CheckpointServiceTest {

    private static final Instant NOW = Instant.parse("2026-01-01T00:00:00Z");

    private final InMemoryAuditEventStore store = new InMemoryAuditEventStore();
    private final TestKeyProvider keyProvider = TestKeyProvider.create();
    private final AtomicInteger ids = new AtomicInteger();
    private final IdGenerator idGenerator = () -> UUID.nameUUIDFromBytes(
            ("id-" + ids.incrementAndGet()).getBytes(StandardCharsets.UTF_8)
    );
    private final Clock clock = Clock.fixed(NOW, ZoneOffset.UTC);
    private final CheckpointService checkpointService = new CheckpointService(
            store,
            keyProvider,
            clock,
            idGenerator
    );
    private final DefaultAuditTrail trail = new DefaultAuditTrail(
            "default",
            store,
            new HashChain(),
            clock,
            idGenerator,
            AuditContextProvider.empty()
    );

    @BeforeEach
    void setUp() {
        trail.success("USER_REGISTERED", null, null, Map.of());
    }

    @Test
    void shouldCreateAndVerifyCheckpoint() {
        AuditCheckpoint checkpoint = checkpointService.createCheckpoint("default");

        assertThat(checkpoint.chainId()).isEqualTo("default");
        assertThat(checkpoint.sequence()).isEqualTo(1);
        assertThat(checkpoint.lastHash()).hasSize(64);
        assertThat(checkpoint.signature()).isNotBlank();
        assertThat(checkpoint.keyId()).isEqualTo("test-key");
        assertThat(new CheckpointVerifier(keyProvider).verify(checkpoint)).isTrue();
    }

    @Test
    void shouldRejectCheckpointForEmptyChain() {
        assertThatThrownBy(() -> checkpointService.createCheckpoint("empty"))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("empty chain");
    }

    @Test
    void shouldSkipWhenHeadIsAlreadyCheckpointed() {
        checkpointService.createCheckpoint("default");

        assertThat(checkpointService.createCheckpointIfPresent("default")).isEmpty();
    }

    @Test
    void shouldReturnEmptyOptionalForEmptyChain() {
        assertThat(checkpointService.createCheckpointIfPresent("empty")).isEmpty();
    }

    @Test
    void shouldRejectTamperedSignature() {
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

        assertThat(new CheckpointVerifier(keyProvider).verify(tampered)).isFalse();
    }

    @Test
    void shouldRejectUnknownKey() {
        AuditCheckpoint checkpoint = checkpointService.createCheckpoint("default");
        AuditCheckpoint unknownKey = new AuditCheckpoint(
                checkpoint.id(),
                checkpoint.chainId(),
                checkpoint.sequence(),
                checkpoint.lastHash(),
                checkpoint.signature(),
                "unknown-key",
                checkpoint.createdAt()
        );

        assertThat(new CheckpointVerifier(keyProvider).verify(unknownKey)).isFalse();
    }
}
