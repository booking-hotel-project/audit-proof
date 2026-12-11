package ru.safoev.audit.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.Test;

class DefaultAuditTrailTest {

    private static final Instant NOW = Instant.parse("2026-01-01T00:00:00Z");
    private static final UUID ACTOR_ID = UUID.fromString("11111111-1111-1111-1111-111111111111");
    private static final UUID TARGET_ID = UUID.fromString("22222222-2222-2222-2222-222222222222");

    private final InMemoryAuditEventStore store = new InMemoryAuditEventStore();
    private final AtomicInteger ids = new AtomicInteger();
    private final IdGenerator idGenerator = () -> UUID.nameUUIDFromBytes(
            ("event-" + ids.incrementAndGet()).getBytes(StandardCharsets.UTF_8)
    );
    private final Clock clock = Clock.fixed(NOW, ZoneOffset.UTC);
    private final AuditContextProvider contextProvider =
            () -> new AuditContext("request-1", "127.0.0.1", "JUnit");

    private final AuditDetailsSanitizer sanitizer = details -> {
        Map<String, String> sanitized = new LinkedHashMap<>();
        details.forEach((key, value) -> sanitized.put(key, "***"));
        return sanitized;
    };

    private final DefaultAuditTrail trail = new DefaultAuditTrail(
            "default",
            store,
            new HashChain(),
            clock,
            idGenerator,
            contextProvider,
            sanitizer
    );

    @Test
    void shouldAppendFirstEvent() {
        AuditEvent event = trail.success(
                "USER_REGISTERED",
                ACTOR_ID,
                TARGET_ID,
                Map.of("email", "user@example.com")
        );

        assertThat(event.sequence()).isEqualTo(1);
        assertThat(event.prevHash()).isEqualTo(ChainState.GENESIS_HASH);
        assertThat(event.hash()).hasSize(64);
        assertThat(event.chainId()).isEqualTo("default");
        assertThat(event.actorId()).isEqualTo(ACTOR_ID);
        assertThat(event.targetId()).isEqualTo(TARGET_ID);
        assertThat(event.requestId()).isEqualTo("request-1");
        assertThat(event.ipAddress()).isEqualTo("127.0.0.1");
        assertThat(event.userAgent()).isEqualTo("JUnit");
        assertThat(event.details()).containsEntry("email", "***");
        assertThat(event.occurredAt()).isEqualTo(NOW);
        assertThat(event.outcome()).isEqualTo(AuditOutcome.SUCCESS);
    }

    @Test
    void shouldLinkSecondEventToFirstHash() {
        AuditEvent first = trail.success("USER_REGISTERED", ACTOR_ID, TARGET_ID, Map.of());
        AuditEvent second = trail.success("USER_UPDATED", ACTOR_ID, TARGET_ID, Map.of());

        assertThat(second.sequence()).isEqualTo(2);
        assertThat(second.prevHash()).isEqualTo(first.hash());
    }

    @Test
    void shouldRecordFailureWithErrorCode() {
        AuditEvent event = trail.failure(
                "LOGIN_FAILED",
                ACTOR_ID,
                TARGET_ID,
                "INVALID_PASSWORD",
                Map.of("identifierType", "EMAIL")
        );

        assertThat(event.outcome()).isEqualTo(AuditOutcome.FAILURE);
        assertThat(event.errorCode()).isEqualTo("INVALID_PASSWORD");
    }

    @Test
    void shouldRejectFailureWithoutErrorCode() {
        assertThatThrownBy(() -> trail.failure(
                "LOGIN_FAILED", ACTOR_ID, TARGET_ID, " ", Map.of()))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("errorCode");
    }

    @Test
    void shouldUseEmptyDetailsWhenNullPassed() {
        AuditEvent event = trail.success("USER_REGISTERED", null, null, null);

        assertThat(event.details()).isEmpty();
    }
}
