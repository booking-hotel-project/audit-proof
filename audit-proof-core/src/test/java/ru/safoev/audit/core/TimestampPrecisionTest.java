package ru.safoev.audit.core;

import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class TimestampPrecisionTest {

    @Test
    void truncatesEventAndCheckpointTimestampsToMicroseconds() {
        Instant precise = Instant.parse("2026-01-01T00:00:00.123456789Z");
        Instant micros = Instant.parse("2026-01-01T00:00:00.123456Z");
        Clock clock = Clock.fixed(precise, ZoneOffset.UTC);
        InMemoryAuditEventStore store = new InMemoryAuditEventStore();
        DefaultAuditTrail trail = new DefaultAuditTrail(
                "default", store, new HashChain(), clock, IdGenerator.random(), AuditContextProvider.empty()
        );
        TestKeyProvider keyProvider = TestKeyProvider.create();
        CheckpointService checkpoints = new CheckpointService(
                store, keyProvider, clock, IdGenerator.random()
        );

        AuditEvent event = trail.success("TEST", null, null, Map.of());
        AuditCheckpoint checkpoint = checkpoints.createCheckpoint("default");

        assertThat(event.occurredAt()).isEqualTo(micros);
        assertThat(checkpoint.createdAt()).isEqualTo(micros);
        assertThat(new AuditVerifier(store, new HashChain(), new CheckpointVerifier(keyProvider))
                .verify("default").valid()).isTrue();
    }
}
