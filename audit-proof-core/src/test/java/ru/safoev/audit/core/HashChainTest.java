package ru.safoev.audit.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Instant;
import java.util.Map;
import java.util.UUID;

import org.junit.jupiter.api.Test;

class HashChainTest {

    private static final Instant OCCURRED_AT = Instant.parse("2026-01-01T00:00:00Z");
    private static final UUID ACTOR_ID = UUID.fromString("11111111-1111-1111-1111-111111111111");
    private static final UUID TARGET_ID = UUID.fromString("22222222-2222-2222-2222-222222222222");

    private final HashChain hashChain = new HashChain();

    @Test
    void shouldProduceSha256Hex() {
        String hash = hashChain.computeHash(
                "default", 1, ChainState.GENESIS_HASH, draft("USER_REGISTERED", Map.of("a", "1")));

        assertThat(hash).matches("[0-9a-f]{64}");
        assertThat(hash).hasSize(64);
    }

    @Test
    void shouldBeDeterministic() {
        AuditEventDraft draft = draft("USER_REGISTERED", Map.of("a", "1"));

        String first = hashChain.computeHash("default", 1, ChainState.GENESIS_HASH, draft);
        String second = hashChain.computeHash("default", 1, ChainState.GENESIS_HASH, draft);

        assertThat(first).isEqualTo(second);
    }

    @Test
    void shouldChangeWhenEventTypeChanges() {
        String first = hashChain.computeHash(
                "default", 1, ChainState.GENESIS_HASH, draft("USER_REGISTERED", Map.of()));
        String second = hashChain.computeHash(
                "default", 1, ChainState.GENESIS_HASH, draft("USER_UPDATED", Map.of()));

        assertThat(first).isNotEqualTo(second);
    }

    @Test
    void shouldChangeWhenPreviousHashChanges() {
        String first = hashChain.computeHash(
                "default", 2, ChainState.GENESIS_HASH, draft("USER_REGISTERED", Map.of()));
        String second = hashChain.computeHash(
                "default", 2, "a".repeat(64), draft("USER_REGISTERED", Map.of()));

        assertThat(first).isNotEqualTo(second);
    }

    @Test
    void shouldRecomputeHashForPersistedEvent() {
        AuditEventDraft draft = draft("USER_REGISTERED", Map.of("email", "u***@example.com"));
        String hash = hashChain.computeHash("default", 1, ChainState.GENESIS_HASH, draft);

        AuditEvent event = new AuditEvent(
                UUID.fromString("33333333-3333-3333-3333-333333333333"),
                "default",
                1,
                draft.eventType(),
                draft.outcome(),
                draft.actorId(),
                draft.targetId(),
                draft.requestId(),
                draft.ipAddress(),
                draft.userAgent(),
                draft.errorCode(),
                draft.details(),
                ChainState.GENESIS_HASH,
                hash,
                draft.occurredAt()
        );

        assertThat(hashChain.computeHash(event)).isEqualTo(hash);
    }

    @Test
    void shouldRejectInvalidPreviousHash() {
        AuditEventDraft draft = draft("USER_REGISTERED", Map.of());

        assertThatThrownBy(() -> hashChain.computeHash("default", 1, "invalid", draft))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("prevHash");
    }

    private AuditEventDraft draft(String eventType, Map<String, String> details) {
        return new AuditEventDraft(
                eventType,
                AuditOutcome.SUCCESS,
                ACTOR_ID,
                TARGET_ID,
                "request-1",
                "127.0.0.1",
                "JUnit",
                null,
                details,
                OCCURRED_AT
        );
    }
}
