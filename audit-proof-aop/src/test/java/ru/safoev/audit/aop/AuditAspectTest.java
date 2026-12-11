package ru.safoev.audit.aop;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.aop.aspectj.annotation.AspectJProxyFactory;
import ru.safoev.audit.core.AuditEvent;
import ru.safoev.audit.core.AuditOutcome;
import ru.safoev.audit.core.AuditContextProvider;
import ru.safoev.audit.core.DefaultAuditTrail;
import ru.safoev.audit.core.InMemoryAuditEventStore;
import ru.safoev.audit.core.AuditTrail;

import java.math.BigDecimal;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class AuditAspectTest {

    private static final UUID ACTOR = UUID.fromString("11111111-1111-1111-1111-111111111111");
    private static final UUID TARGET = UUID.fromString("22222222-2222-2222-2222-222222222222");

    private final InMemoryAuditEventStore store = new InMemoryAuditEventStore();
    private final AuditTrail trail = new DefaultAuditTrail(
            "default",
            store,
            new ru.safoev.audit.core.HashChain(),
            Clock.fixed(Instant.parse("2026-01-01T00:00:00Z"), ZoneOffset.UTC),
            ru.safoev.audit.core.IdGenerator.random(),
            AuditContextProvider.empty()
    );
    private final AtomicReference<RecordedFailure> recordedFailure = new AtomicReference<>();
    private TestService service;

    @BeforeEach
    void setUp() {
        AuditExceptionRecorder recorder = (eventType, actorId, targetId, errorCode, details) ->
                recordedFailure.set(new RecordedFailure(eventType, actorId, targetId, errorCode, details));
        AuditAspect aspect = new AuditAspect(trail, () -> Optional.of(ACTOR), recorder);
        AspectJProxyFactory factory = new AspectJProxyFactory(new TestService());
        factory.addAspect(aspect);
        service = factory.getProxy();
    }

    @Test
    void recordsSuccessWithResultDetailsAndActor() {
        CreateOrder request = new CreateOrder("C-1", new BigDecimal("12.50"));

        Result result = service.create(request);

        List<AuditEvent> events = store.findAll("default");
        assertThat(events).hasSize(1);
        AuditEvent event = events.get(0);
        assertThat(event.eventType()).isEqualTo("ORDER_CREATED");
        assertThat(event.outcome()).isEqualTo(AuditOutcome.SUCCESS);
        assertThat(event.actorId()).isEqualTo(ACTOR);
        assertThat(event.targetId()).isEqualTo(result.id());
        assertThat(event.details())
                .containsEntry("customerId", "C-1")
                .containsEntry("amount", "12.50");
    }

    @Test
    void recordsBusinessFailureWithoutThrowing() {
        Result result = service.reject(TARGET);

        AuditEvent event = store.findAll("default").get(0);
        assertThat(result.id()).isEqualTo(TARGET);
        assertThat(event.eventType()).isEqualTo("ORDER_REJECTED");
        assertThat(event.outcome()).isEqualTo(AuditOutcome.FAILURE);
        assertThat(event.errorCode()).isEqualTo("ORDER_REJECTED");
        assertThat(event.details()).containsEntry("reason", "risk check");
    }

    @Test
    void recordsExceptionThroughRecorderAndRethrowsOriginalException() {
        assertThatThrownBy(() -> service.explode(TARGET))
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("boom");

        RecordedFailure failure = recordedFailure.get();
        assertThat(failure).isNotNull();
        assertThat(failure.eventType()).isEqualTo("ORDER_EXPLODED");
        assertThat(failure.targetId()).isEqualTo(TARGET);
        assertThat(failure.errorCode()).isEqualTo("ORDER_FAILED");
        assertThat(failure.details()).containsEntry("reason", "boom");
        assertThat(store.findAll("default")).isEmpty();
    }

    @Test
    void doesNotAuditExceptionWhenDisabled() {
        assertThatThrownBy(() -> service.ignore(TARGET))
                .isInstanceOf(IllegalStateException.class);

        assertThat(recordedFailure.get()).isNull();
        assertThat(store.findAll("default")).isEmpty();
    }

    public record CreateOrder(String customerId, BigDecimal amount) {
    }

    public record Result(UUID id) {
    }

    public record RecordedFailure(
            String eventType,
            UUID actorId,
            UUID targetId,
            String errorCode,
            Map<String, String> details
    ) {
    }

    public static class TestService {

        @Audit(
                eventType = "ORDER_CREATED",
                targetId = "#result.id",
                details = {
                        @AuditDetail(key = "customerId", value = "#request.customerId"),
                        @AuditDetail(key = "amount", value = "#request.amount")
                }
        )
        public Result create(CreateOrder request) {
            return new Result(UUID.randomUUID());
        }

        @Audit(
                eventType = "ORDER_REJECTED",
                outcome = AuditOutcome.FAILURE,
                errorCode = "ORDER_REJECTED",
                targetId = "#id",
                details = @AuditDetail(key = "reason", value = "'risk check'")
        )
        public Result reject(UUID id) {
            return new Result(id);
        }

        @Audit(
                eventType = "ORDER_EXPLODED",
                exceptionErrorCode = "ORDER_FAILED",
                targetId = "#id",
                details = @AuditDetail(key = "reason", value = "#exception.message")
        )
        public void explode(UUID id) {
            throw new IllegalStateException("boom");
        }

        @Audit(
                eventType = "ORDER_IGNORED",
                auditException = false,
                targetId = "#id"
        )
        public void ignore(UUID id) {
            throw new IllegalStateException("ignored");
        }
    }
}
