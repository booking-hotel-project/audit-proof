package ru.safoev.audit.jpa;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.orm.jpa.DataJpaTest;
import ru.safoev.audit.core.AuditCheckpoint;
import ru.safoev.audit.core.AuditEvent;
import ru.safoev.audit.core.AuditEventFilter;
import ru.safoev.audit.core.AuditVerifier;
import ru.safoev.audit.core.ChainState;
import ru.safoev.audit.core.DefaultAuditTrail;
import ru.safoev.audit.core.HashChain;
import ru.safoev.audit.core.PageResult;
import ru.safoev.audit.core.VerificationResult;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

@DataJpaTest
class JpaAuditEventStoreTest {

    @Autowired
    private AuditEventJpaRepository eventRepository;

    @Autowired
    private AuditChainJpaRepository chainRepository;

    @Autowired
    private AuditCheckpointJpaRepository checkpointRepository;

    private JpaAuditEventStore store;
    private DefaultAuditTrail trail;
    private JpaAuditQueryService queryService;

    @BeforeEach
    void setUp() {
        AuditEventMapper mapper = new AuditEventMapper(new ObjectMapper());
        store = new JpaAuditEventStore(eventRepository, chainRepository, checkpointRepository, mapper);
        trail = new DefaultAuditTrail("orders", store);
        queryService = new JpaAuditQueryService(eventRepository, checkpointRepository, mapper);
    }

    @Test
    void appendsEventsAndVerifiesChain() {
        UUID actor = UUID.randomUUID();
        UUID target = UUID.randomUUID();

        AuditEvent first = trail.success(
                "ORDER_CREATED",
                actor,
                target,
                Map.of("orderId", "42", "amount", "100.00")
        );
        AuditEvent second = trail.failure(
                "ORDER_FAILED",
                actor,
                target,
                "PAYMENT_DECLINED",
                Map.of("reason", "insufficient_funds")
        );

        assertThat(first.sequence()).isEqualTo(1);
        assertThat(second.sequence()).isEqualTo(2);
        assertThat(second.prevHash()).isEqualTo(first.hash());
        assertThat(store.findAll("orders")).containsExactly(first, second);
        assertThat(store.findBySequence("orders", 2)).contains(second);
        assertThat(store.findBySequence("orders", 99)).isEmpty();
        assertThat(store.readChainState("orders").lastHash()).isEqualTo(second.hash());

        VerificationResult result = new AuditVerifier(store, new HashChain()).verify("orders");
        assertThat(result.valid()).isTrue();
        assertThat(result.checkedEvents()).isEqualTo(2);
    }

    @Test
    void roundTripsDetailsThroughJson() {
        AuditEvent event = trail.success(
                "PROFILE_UPDATED",
                null,
                null,
                Map.of("email", "masked@example.com", "field", "email")
        );

        AuditEvent loaded = store.findBySequence("orders", event.sequence()).orElseThrow();
        assertThat(loaded.details()).containsExactlyInAnyOrderEntriesOf(event.details());
        assertThat(loaded.id()).isEqualTo(event.id());
        assertThat(loaded.occurredAt()).isEqualTo(event.occurredAt());
    }

    @Test
    void queriesWithFiltersAndPagination() {
        UUID actorA = UUID.randomUUID();
        UUID actorB = UUID.randomUUID();

        trail.success("A1", actorA, null, Map.of());
        trail.success("A2", actorA, null, Map.of());
        trail.success("B1", actorB, null, Map.of());

        PageResult<AuditEvent> firstPage = queryService.find(new AuditEventFilter(
                "orders", null, actorA, null, null, null, 0, 1
        ));

        assertThat(firstPage.total()).isEqualTo(2);
        assertThat(firstPage.items()).hasSize(1);
        assertThat(firstPage.items().getFirst().actorId()).isEqualTo(actorA);
        assertThat(firstPage.items().getFirst().eventType()).isEqualTo("A2");

        PageResult<AuditEvent> all = queryService.find(new AuditEventFilter(
                "orders", "B1", null, null, null, null, 0, 10
        ));
        assertThat(all.total()).isEqualTo(1);
        assertThat(all.items().getFirst().eventType()).isEqualTo("B1");
    }

    @Test
    void persistsAndReadsCheckpoints() {
        AuditEvent event = trail.success("ORDER_CREATED", null, null, Map.of());
        AuditCheckpoint checkpoint = new AuditCheckpoint(
                UUID.randomUUID(),
                "orders",
                event.sequence(),
                event.hash(),
                "c2lnbmF0dXJl",
                "demo-key",
                Instant.now()
        );

        store.saveCheckpoint(checkpoint);

        assertThat(store.findCheckpoints("orders")).containsExactly(checkpoint);
        assertThat(queryService.findCheckpoints("orders")).containsExactly(checkpoint);
    }

    @Test
    void missingChainStartsAtGenesis() {
        ChainState state = store.readChainState("missing");

        assertThat(state.lastSequence()).isZero();
        assertThat(state.lastHash()).isEqualTo(ChainState.GENESIS_HASH);
    }

    @Test
    void ensureChainCreatesOnlyOnce() {
        store.ensureChain("billing");
        store.ensureChain("billing");

        assertThat(chainRepository.findAll()).filteredOn(chain -> chain.getChainId().equals("billing"))
                .hasSize(1);
    }

    @Test
    void rejectsAppendingEventThatDoesNotMatchNewState() {
        AuditEvent event = trail.success("ORDER_CREATED", null, null, Map.of());

        org.assertj.core.api.Assertions.assertThatThrownBy(() -> store.append(
                event,
                new ChainState("orders", event.sequence() + 1, event.hash())
        )).isInstanceOf(IllegalArgumentException.class);
    }
    @Test
    void prunesEventsAndAdvancesRetentionFloor() {
        AuditEvent first = trail.success("ONE", null, null, Map.of());
        AuditEvent second = trail.success("TWO", null, null, Map.of());
        trail.success("THREE", null, null, Map.of());

        store.prune("orders", second.sequence(), second.hash());

        assertThat(store.findAll("orders")).extracting(AuditEvent::eventType).containsExactly("THREE");
        assertThat(store.retentionState("orders").firstSequence()).isEqualTo(2);
        assertThat(store.retentionState("orders").firstHash()).isEqualTo(second.hash());
        assertThat(new AuditVerifier(store, new HashChain()).verify("orders").valid()).isTrue();

        AuditEvent fourth = trail.success("FOUR", null, null, Map.of());
        assertThat(fourth.sequence()).isEqualTo(4);
        assertThat(store.findAll("orders")).extracting(AuditEvent::eventType)
                .containsExactly("THREE", "FOUR");
        assertThat(new AuditVerifier(store, new HashChain()).verify("orders").valid()).isTrue();
    }
}
