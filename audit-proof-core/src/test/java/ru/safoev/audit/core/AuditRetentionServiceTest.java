package ru.safoev.audit.core;

import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class AuditRetentionServiceTest {

    @Test
    void archivesAndPrunesThroughSignedCheckpoint() {
        InMemoryAuditEventStore store = new InMemoryAuditEventStore();
        TestKeyProvider keys = TestKeyProvider.create();
        Clock clock = Clock.fixed(Instant.parse("2026-01-01T00:00:00Z"), ZoneOffset.UTC);
        DefaultAuditTrail trail = new DefaultAuditTrail(
                "default", store, new HashChain(), clock, IdGenerator.random(), AuditContextProvider.empty()
        );
        CheckpointService checkpoints = new CheckpointService(store, keys, clock, IdGenerator.random());

        trail.success("ONE", null, null, Map.of());
        checkpoints.createCheckpoint("default");
        trail.success("TWO", null, null, Map.of());
        checkpoints.createCheckpoint("default");
        trail.success("THREE", null, null, Map.of());

        List<AuditEvent> archived = new ArrayList<>();
        AuditRetentionService retention = new AuditRetentionService(
                store,
                (chainId, events, checkpoint) -> archived.addAll(events),
                new CheckpointVerifier(keys)
        );

        RetentionResult result = retention.prune("default", 2);

        assertThat(result.firstSequence()).isEqualTo(2);
        assertThat(result.archivedEvents()).isEqualTo(2);
        assertThat(archived).extracting(AuditEvent::eventType).containsExactly("ONE", "TWO");
        assertThat(store.retentionState("default").firstSequence()).isEqualTo(2);
        assertThat(store.findAll("default")).extracting(AuditEvent::eventType).containsExactly("THREE");

        VerificationResult verification = new AuditVerifier(
                store, new HashChain(), new CheckpointVerifier(keys)
        ).verify("default");
        assertThat(verification.valid()).isTrue();
        assertThat(verification.checkedEvents()).isEqualTo(1);
        assertThat(verification.checkedCheckpoints()).isEqualTo(2);

        trail.success("FOUR", null, null, Map.of());
        assertThat(new AuditVerifier(store, new HashChain(), new CheckpointVerifier(keys))
                .verify("default").valid()).isTrue();
    }
}
